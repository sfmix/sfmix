"""A small in-memory NetBox for development and tests. All data is synthetic."""
import json

import httpx

ASSETS = "/api/plugins/inventory/assets/"


class FakeNetBox:
    def __init__(self):
        self.down, self.messages = False, []
        maker = {"id": 2, "name": "Generic"}
        self.profiles = [{"id": i, "name": n} for i, n in enumerate(("Supply", "Cord", "Tool", "Transceiver"), 1)]

        def t(pk, model, profile=None, by=maker, what=""):
            return {"id": pk, "model": model, "manufacturer": by, "description": what,
                    "profile": next((p for p in self.profiles if p["name"] == profile), None)}
        acme = {"id": 3, "name": "Acme"}
        self.modules = [t(1, "LC-LC 3 m", "Cord"), t(2, "Label maker", "Tool"),
                        t(3, "Q.100", "Transceiver", acme, "QSFP28 100GBASE-LR4"), t(4, "Library entry")]
        self.devices = [t(1, "Example 48", None, acme)]
        sites = {n: {"slug": s, "name": n} for n, s in
                 (("fmt01", "fmt01"), ("scl02", "scl02"), ("Unassigned", "unassigned"))}
        self.locations = [{"id": i, "name": n, "site": sites[s]} for i, n, s in (
            (1, "Storage", "fmt01"), (2, "Cabinet", "scl02"), (3, "Ada Example", "Unassigned"))]
        self.assets, self.next = {}, 1
        self.shelved = [{"id": 1, "name": "spare-switch", "serial": "SYN0001", "device_type": {"id": 1},
                         "location": {"id": 1}}]
        self.stock(1, 1, 40)
        self.stock(3, 2, 1, "SYN0002")

    def stock(self, module, location, quantity, serial=None):
        pk, self.next = self.next, self.next + 1
        self.assets[pk] = {"id": pk, "module_type": {"id": module}, "storage_location": {"id": location},
                           "serial": serial, "description": "", "custom_fields": {"quantity": quantity}}
        return self.assets[pk]

    def _change(self, a, body):
        if "storage_location" in body:
            a["storage_location"] = {"id": body["storage_location"]}
        a["custom_fields"].update(body.get("custom_fields", {}))

    def __call__(self, request):
        if self.down:
            raise httpx.ConnectError("down")
        path, body = request.url.path, json.loads(request.content) if request.content else None
        for b in body if isinstance(body, list) else [body] if body else []:
            self.messages.append(b["changelog_message"])
        if request.method == "GET" and path.startswith(ASSETS) and path != ASSETS:
            a = self.assets.get(int(path.split("/")[-2]))
            return httpx.Response(200, json=a) if a else httpx.Response(404, json={})
        if request.method == "GET":
            name = request.url.params.get("name")
            rows = {"/api/dcim/module-types/": self.modules, "/api/dcim/device-types/": self.devices,
                    "/api/dcim/locations/": self.locations, ASSETS: list(self.assets.values()),
                    "/api/dcim/devices/": self.shelved, "/api/dcim/manufacturers/": [{"id": 2, "name": "Generic"}],
                    "/api/dcim/module-type-profiles/": self.profiles}[path]
            rows = [r for r in rows if name is None or r["name"] == name][int(request.url.params.get("offset", 0)):]
            return httpx.Response(200, json={"count": len(rows), "results": rows})
        if request.method == "POST" and path == "/api/dcim/module-types/":
            t = {"id": 100 + len(self.modules), "model": body["model"], "manufacturer": {"id": 2, "name": "Generic"},
                 "description": "", "profile": next(p for p in self.profiles if p["id"] == body["profile"])}
            self.modules.append(t)
            return httpx.Response(201, json=t)
        if request.method == "POST" and path == ASSETS:
            a = self.stock(body["module_type"], body["storage_location"], body["custom_fields"]["quantity"], body["serial"])
            a["description"] = body["description"]
            return httpx.Response(201, json=a)
        if request.method == "PATCH" and path == ASSETS:
            if any(b.get("custom_fields", {}).get("quantity", 0) < 0 for b in body):
                return httpx.Response(400, json={})
            for b in body:
                self._change(self.assets[b["id"]], b)
            return httpx.Response(200, json=[])
        if request.method == "DELETE" and path.startswith(ASSETS):
            del self.assets[int(path.split("/")[-2])]
            return httpx.Response(204)
        return httpx.Response(405, json={})


transport = httpx.MockTransport(FakeNetBox())
