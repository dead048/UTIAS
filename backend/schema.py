"""Expand the shared collection handlers into concrete OpenAPI paths."""

from copy import deepcopy


def document(app, kinds):
    original = app.openapi

    def build():
        if app.openapi_schema is not None:
            return app.openapi_schema
        result = original()
        paths = result["paths"]
        specific = {
            "iocs": ["tags", "notes", "verdict", "enrich", "feedback"],
            "alerts": ["assign", "resolve", "escalate", "notes"],
            "incidents": ["timeline", "notes", "evidence", "remediation", "close", "assign"],
            "data-sources": ["test", "sync"],
            "jobs": ["cancel", "retry"],
            "users": ["logout", "reset"],
            "reports": ["email"],
            "actors": ["notes"],
            "campaigns": ["notes"],
            "malware": ["notes"],
            "watchlists": ["notes"],
        }

        def expose(pattern, method, params):
            target = pattern
            for key, value in params.items():
                target = target.replace("{" + key + "}", value)
            op = deepcopy(paths[pattern][method])
            op["parameters"] = [p for p in op.get("parameters", []) if p["name"] not in params]
            group = params.get("kind", "dashboard")
            op["tags"] = [group]
            op["summary"] = method.upper() + " " + target
            op["operationId"] = (
                method
                + "_"
                + target.strip("/")
                .replace("/", "_")
                .replace("{", "")
                .replace("}", "")
                .replace("-", "_")
            )
            paths.setdefault(target, {})[method] = op

        for k in [*kinds, "users", "roles", "settings", "keys", "audit-logs"]:
            par = {"kind": k}
            if k != "settings":
                expose("/api/{kind}", "get", par)
            if k not in ["jobs", "audit-logs", "notifications", "detections"]:
                expose("/api/{kind}", "post", par)
            if k in kinds:
                for suffix in ["", "/timeline", "/relationships"]:
                    expose("/api/{kind}/{id}" + suffix, "get", par)
            if k not in ["jobs", "audit-logs", "reports", "settings", "keys"]:
                expose("/api/{kind}/{id}", "patch", par)
            if k in [
                "iocs",
                "watchlists",
                "data-sources",
                "reports",
                "schedules",
                "users",
                "roles",
                "keys",
                "searches",
            ]:
                expose("/api/{kind}/{id}", "delete", par)
            if k in ["iocs", "alerts", "notifications"]:
                expose("/api/{kind}/bulk-update", "post", par)
            for action in specific.get(k, []):
                expose("/api/{kind}/{id}/{action}", "post", dict(par, action=action))
        for x in ["summary", "source-health", "timeseries", "top-threats"]:
            expose("/api/dashboard/{section}", "get", {"section": x})
        for path in list(paths):
            if path.startswith(("/api/{kind}", "/api/dashboard/{section}")):
                del paths[path]
        result["components"]["securitySchemes"] = {
            "Session": {"type": "apiKey", "in": "cookie", "name": "access"},
            "APIKey": {"type": "http", "scheme": "bearer"},
        }
        for path, ops in paths.items():
            if path.startswith("/api/") and not path.startswith("/api/auth/"):
                for op in ops.values():
                    op["security"] = [{"Session": []}, {"APIKey": []}]
        return result

    app.openapi = build
