// Minimal hash router. Routes:
//   #/                         scan (upload)
//   #/scan/<job>               live progress, then results
//   #/scan/<job>/driver/<id>   one driver's findings
//   #/history  #/benchmarks[/<id>]  #/system
import { useEffect, useState } from "react";

export function parseHash(hash = window.location.hash) {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  const [page = "scan", a, b, c] = parts;
  if (page === "scan") return { page: a ? "job" : "scan", job: a || null, driver: b === "driver" ? c || null : null };
  if (page === "benchmarks") return { page, benchmark: a || null };
  if (["history", "system"].includes(page)) return { page };
  return { page: "notfound" };
}

export function href(route) {
  switch (route.page) {
    case "job":
      return `#/scan/${encodeURIComponent(route.job)}${route.driver ? `/driver/${encodeURIComponent(route.driver)}` : ""}`;
    case "benchmarks":
      return `#/benchmarks${route.benchmark ? `/${encodeURIComponent(route.benchmark)}` : ""}`;
    case "history":
    case "system":
      return `#/${route.page}`;
    default:
      return "#/";
  }
}

export function navigate(route) {
  const next = href(route);
  if (window.location.hash !== next) window.location.hash = next;
}

export function useRoute() {
  const [route, setRoute] = useState(() => parseHash());
  useEffect(() => {
    const onChange = () => {
      setRoute(parseHash());
      window.scrollTo({ top: 0 });
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}
