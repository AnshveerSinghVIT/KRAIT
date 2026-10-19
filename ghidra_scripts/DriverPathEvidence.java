/* DriverPathEvidence.java — Ghidra headless post-script for Driver Guardian.
 *
 * Purpose (defensive triage): decide, for a Windows kernel driver, whether a
 * catalogued dangerous capability is *reachable* from the user-mode-facing
 * device-control dispatch path, and whether that path carries any of the
 * expected access-control checks. It emits JSON that the Python capability
 * engine consumes through apply_path_evidence(); it draws no conclusions of
 * its own and invents no categories.
 *
 * Inputs  (postScript args): <configJsonPath> <outputJsonPath>
 *   configJson: { dispatch_apis[], device_control_major, categories{api:cat},
 *                 checks{api:name} }  (produced by guardian.ghidra.runner)
 * Output: { version, dispatch_routines[], paths[ {category, api, function,
 *           call_site, from_dispatch, checks[], depth} ] }
 *
 * Method
 *   1. Resolve each imported/known API to its address (thunks included).
 *   2. Identify dispatch routines: the targets stored into the DriverObject
 *      MajorFunction table, recovered by scanning functions that reference the
 *      dispatch-setup APIs and, as a fallback, every function that calls a
 *      device-control-shaped API. (Headless recovery of the exact table index
 *      is unreliable across compilers, so we over-approximate the entry set
 *      and let reachability + the Python engine's weighting do the filtering.)
 *   3. Forward-traverse the call graph from each dispatch routine to any
 *      function that calls a catalogued dangerous API, bounded in depth.
 *   4. Record, per reached call site, which check APIs are called anywhere on
 *      the traversed path. No check on the path => reported with empty checks,
 *      which the engine treats as 'unprotected'.
 *
 * Compatible with Ghidra 11.x/12.x headless (analyzeHeadless compiles .java
 * scripts). Uses only stable FlatProgramAPI / Listing / ReferenceManager APIs.
 */
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class DriverPathEvidence extends GhidraScript {

    private static final int MAX_DEPTH = 6;
    private static final int MAX_PATHS = 2000;

    private Map<String, String> categories = new HashMap<>(); // apiLower -> category
    private Map<String, String> checks = new HashMap<>();      // apiLower -> checkName
    private Set<String> dispatchApis = new HashSet<>();        // lower-case

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            println("DriverPathEvidence: expected <configJson> <outputJson>");
            return;
        }
        parseConfig(new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8));

        // api address -> api display name, for every catalogued/check/dispatch API
        Map<Address, String> apiAt = resolveApiAddresses();

        // function -> set of (api names) it calls directly
        FunctionManager fm = currentProgram.getFunctionManager();
        Map<Function, Set<String>> directCalls = new HashMap<>();
        Map<Function, Set<String>> directChecks = new HashMap<>();
        for (Function f : fm.getFunctions(true)) {
            indexFunction(f, apiAt, directCalls, directChecks);
        }

        Set<Function> dispatch = findDispatchRoutines(apiAt, directCalls);

        List<Map<String, Object>> paths = new ArrayList<>();
        // When handlers were not recovered, the fallback "entries" are just the
        // functions that call a dangerous API; list none as dispatch routines.
        Set<Function> reported = dispatchResolved ? dispatch : new HashSet<>();
        for (Function entry : dispatch) {
            traverse(entry, directCalls, directChecks, paths);
            if (paths.size() >= MAX_PATHS) break;
        }

        writeJson(args[1], reported, paths);
        println("DriverPathEvidence: dispatch_resolved=" + dispatchResolved + ", "
                + reported.size() + " dispatch routines, " + paths.size() + " dangerous call sites");
    }

    /* ---- config -------------------------------------------------------- */

    private void parseConfig(String json) {
        categories = extractStringMap(json, "categories");
        checks = extractStringMap(json, "checks");
        for (String s : extractStringArray(json, "dispatch_apis")) {
            dispatchApis.add(s.toLowerCase());
        }
    }

    /* ---- API resolution ------------------------------------------------ */

    private Map<Address, String> resolveApiAddresses() {
        Map<Address, String> out = new HashMap<>();
        SymbolTable st = currentProgram.getSymbolTable();
        for (Symbol sym : st.getAllSymbols(true)) {
            String name = sym.getName();
            if (name == null || name.isEmpty()) continue;
            String base = stripDecoration(name).toLowerCase();
            if (categories.containsKey(base) || checks.containsKey(base) || dispatchApis.contains(base)) {
                out.put(sym.getAddress(), stripDecoration(name));
            }
        }
        return out;
    }

    private String stripDecoration(String name) {
        // Normalise __imp_Foo, Foo@4, _Foo, mangled leading underscores.
        String n = name;
        if (n.startsWith("__imp_")) n = n.substring(6);
        int at = n.indexOf('@');
        if (at > 0) n = n.substring(0, at);
        while (n.startsWith("_") && n.length() > 1) n = n.substring(1);
        return n;
    }

    /* ---- per-function indexing ---------------------------------------- */

    private void indexFunction(Function f, Map<Address, String> apiAt,
                               Map<Function, Set<String>> directCalls,
                               Map<Function, Set<String>> directChecks) {
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        Set<String> calls = new HashSet<>();
        Set<String> guards = new HashSet<>();
        Address start = f.getEntryPoint();
        Address end = f.getBody().getMaxAddress();
        for (Address a = start; a != null && a.compareTo(end) <= 0; a = a.next()) {
            for (Reference ref : rm.getReferencesFrom(a)) {
                if (!ref.getReferenceType().isCall() && !ref.getReferenceType().isJump()
                        && !ref.getReferenceType().isData()) {
                    continue;
                }
                Address to = ref.getToAddress();
                String api = apiAt.get(to);
                if (api == null) {
                    // follow one thunk hop
                    Function tf = fm.getFunctionAt(to);
                    if (tf != null && tf.isThunk() && tf.getThunkedFunction(true) != null) {
                        api = apiAt.get(tf.getThunkedFunction(true).getEntryPoint());
                    }
                }
                if (api == null) continue;
                String lower = api.toLowerCase();
                if (categories.containsKey(lower)) calls.add(api + "@" + a.toString());
                if (checks.containsKey(lower)) guards.add(checks.get(lower));
            }
        }
        if (!calls.isEmpty()) directCalls.put(f, calls);
        if (!guards.isEmpty()) directChecks.put(f, guards);
    }

    /* ---- dispatch routine identification ------------------------------ */

    /** True for code defined in this binary (not an import stub or thunk). */
    private boolean isInternal(Function f) {
        return f != null && !f.isExternal() && !f.isThunk();
    }

    private boolean dispatchResolved = false;

    private Set<Function> findDispatchRoutines(Map<Address, String> apiAt,
                                               Map<Function, Set<String>> directCalls) {
        Set<Function> dispatch = new HashSet<>();
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();

        // Setup functions (DriverEntry / AddDevice) are the ones that create a
        // device or WDF queue. They register handlers by *storing* function
        // addresses (DriverObject->MajorFunction[i] = Handler, or a WDF
        // callback struct), so a handler shows up as a non-call reference to an
        // internal function's entry point from inside the setup function. Calls
        // made by the setup function are init-time code and are NOT entries.
        Set<Address> dispatchApiAddrs = new HashSet<>();
        for (Map.Entry<Address, String> e : apiAt.entrySet()) {
            if (dispatchApis.contains(e.getValue().toLowerCase())) dispatchApiAddrs.add(e.getKey());
        }
        for (Function f : fm.getFunctions(true)) {
            if (!isInternal(f)) continue;
            boolean setsUpDevice = false;
            List<Function> pointerTargets = new ArrayList<>();
            Address end = f.getBody().getMaxAddress();
            for (Address a = f.getEntryPoint(); a != null && a.compareTo(end) <= 0; a = a.next()) {
                for (Reference ref : rm.getReferencesFrom(a)) {
                    Address to = ref.getToAddress();
                    if (dispatchApiAddrs.contains(to)) setsUpDevice = true;
                    if (ref.getReferenceType().isCall() || ref.getReferenceType().isJump()) continue;
                    Function target = fm.getFunctionAt(to);
                    if (isInternal(target) && !target.equals(f)) pointerTargets.add(target);
                }
            }
            if (setsUpDevice) dispatch.addAll(pointerTargets);
        }
        dispatchResolved = !dispatch.isEmpty();
        // No handler could be recovered (stripped, packed, or an unusual
        // registration pattern). Do NOT guess: dangerous calls are still
        // reported, but with from_dispatch=false so the engine does not treat
        // them as user-reachable.
        if (!dispatchResolved) dispatch.addAll(directCalls.keySet());
        return dispatch;
    }

    /* ---- forward reachability ----------------------------------------- */

    private void traverse(Function entry, Map<Function, Set<String>> directCalls,
                          Map<Function, Set<String>> directChecks,
                          List<Map<String, Object>> paths) {
        Set<Function> visited = new HashSet<>();
        ArrayDeque<Object[]> stack = new ArrayDeque<>(); // (function, depth, checksOnPath)
        Set<String> rootChecks = new HashSet<>(directChecks.getOrDefault(entry, new HashSet<>()));
        stack.push(new Object[]{entry, 0, rootChecks});
        while (!stack.isEmpty()) {
            Object[] frame = stack.pop();
            Function f = (Function) frame[0];
            int depth = (Integer) frame[1];
            @SuppressWarnings("unchecked")
            Set<String> onPath = (Set<String>) frame[2];
            if (!visited.add(f) || depth > MAX_DEPTH) continue;

            Set<String> here = new HashSet<>(onPath);
            here.addAll(directChecks.getOrDefault(f, new HashSet<>()));

            for (String callRecord : directCalls.getOrDefault(f, new HashSet<>())) {
                int at = callRecord.lastIndexOf('@');
                String api = at > 0 ? callRecord.substring(0, at) : callRecord;
                String site = at > 0 ? callRecord.substring(at + 1) : null;
                String category = categories.get(api.toLowerCase());
                if (category == null) continue;
                Map<String, Object> p = new HashMap<>();
                p.put("category", category);
                p.put("api", api);
                p.put("function", f.getName());
                p.put("call_site", site);
                p.put("from_dispatch", dispatchResolved);
                p.put("depth", depth);
                p.put("checks", new ArrayList<>(new TreeSet<>(here)));
                paths.add(p);
                if (paths.size() >= MAX_PATHS) return;
            }
            for (Function callee : f.getCalledFunctions(monitor)) {
                if (isInternal(callee)) stack.push(new Object[]{callee, depth + 1, here});
            }
        }
    }

    /* ---- minimal JSON (no external deps in the Ghidra runtime) --------- */

    private void writeJson(String path, Set<Function> dispatch,
                           List<Map<String, Object>> paths) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"version\":\"1\",\"dispatch_resolved\":").append(dispatchResolved)
          .append(",\"dispatch_routines\":[");
        boolean first = true;
        TreeSet<String> names = new TreeSet<>();
        for (Function f : dispatch) names.add(f.getName());
        for (String n : names) {
            if (!first) sb.append(',');
            sb.append(quote(n));
            first = false;
        }
        sb.append("],\"paths\":[");
        first = true;
        for (Map<String, Object> p : paths) {
            if (!first) sb.append(',');
            sb.append('{');
            sb.append("\"category\":").append(quote((String) p.get("category"))).append(',');
            sb.append("\"api\":").append(quote((String) p.get("api"))).append(',');
            sb.append("\"function\":").append(quote((String) p.get("function"))).append(',');
            sb.append("\"call_site\":").append(quote((String) p.get("call_site"))).append(',');
            sb.append("\"from_dispatch\":").append(p.get("from_dispatch")).append(',');
            sb.append("\"depth\":").append(p.get("depth")).append(',');
            sb.append("\"checks\":[");
            @SuppressWarnings("unchecked")
            List<String> cs = (List<String>) p.get("checks");
            for (int i = 0; i < cs.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(quote(cs.get(i)));
            }
            sb.append("]}");
            first = false;
        }
        sb.append("]}");
        try (PrintWriter w = new PrintWriter(path, "UTF-8")) {
            w.write(sb.toString());
        }
    }

    private String quote(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }

    /* ---- tiny JSON readers (config is machine-generated, so this is safe) */

    private Map<String, String> extractStringMap(String json, String key) {
        Map<String, String> out = new HashMap<>();
        int obj = findObjectValue(json, key);
        if (obj < 0) return out;
        int end = matchBrace(json, obj);
        String body = json.substring(obj + 1, end);
        int i = 0;
        while (i < body.length()) {
            int ks = body.indexOf('"', i);
            if (ks < 0) break;
            int ke = body.indexOf('"', ks + 1);
            int vs = body.indexOf('"', ke + 1);
            int ve = body.indexOf('"', vs + 1);
            if (ke < 0 || vs < 0 || ve < 0) break;
            out.put(body.substring(ks + 1, ke), body.substring(vs + 1, ve));
            i = ve + 1;
        }
        return out;
    }

    private List<String> extractStringArray(String json, String key) {
        List<String> out = new ArrayList<>();
        String marker = "\"" + key + "\"";
        int k = json.indexOf(marker);
        if (k < 0) return out;
        int lb = json.indexOf('[', k);
        int rb = json.indexOf(']', lb);
        if (lb < 0 || rb < 0) return out;
        String body = json.substring(lb + 1, rb);
        int i = 0;
        while (i < body.length()) {
            int s = body.indexOf('"', i);
            if (s < 0) break;
            int e = body.indexOf('"', s + 1);
            if (e < 0) break;
            out.add(body.substring(s + 1, e));
            i = e + 1;
        }
        return out;
    }

    private int findObjectValue(String json, String key) {
        int k = json.indexOf("\"" + key + "\"");
        if (k < 0) return -1;
        return json.indexOf('{', k);
    }

    private int matchBrace(String json, int open) {
        int depth = 0;
        for (int i = open; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c == '{') depth++;
            else if (c == '}') { depth--; if (depth == 0) return i; }
        }
        return json.length() - 1;
    }
}
