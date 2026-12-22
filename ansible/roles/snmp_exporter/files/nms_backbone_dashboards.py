"""Backbone Capacity dashboard for the SFMIX NMS folder (design doc 021).

  Backbone Capacity   /d/sfmix-backbone-capacity   how loaded the backbone
                      would be after each single failure, whether the model
                      behind that still matches the port counters, the demand
                      between switches it is fed, and the health of the
                      sflow-demand collector.

Data sources:
  sfmix:backbone_failure_worst_ratio      rules/backbone.rules.yml: worst link
                                          per failure, from the portal's model
  sfmix_backbone_model_*                  portal /metrics/ (failure model)
  sfmix:backbone_demand_bps:by_{pair,vni} rules/backbone.rules.yml
  sfmix_sflow_demand_*                    sflow-demand on metrics.sfo02

The failure results show where one cut would hurt most: keep this dashboard
out of any public or shared-link view (doc 021, "Shared risk").

Imported by gen_nms_dashboards.py, which pushes it alongside the others and
substitutes the real datasource uid.
"""

DS_PROM = {"type": "prometheus", "uid": "${DS_PROMETHEUS}"}
UID = "sfmix-backbone-capacity"
PORTAL = "https://portal.sfmix.org/admin/circuits/failures/"
NEUTRAL = [{"color": "#c8ccd1", "value": None}]
LOAD_STEPS = [{"color": "#3d9950", "value": None}, {"color": "#e8a33d", "value": 0.6},
              {"color": "#e0226e", "value": 0.8}]
ERROR_STEPS = [{"color": "#3d9950", "value": None}, {"color": "#e8a33d", "value": 0.03},
               {"color": "#e0226e", "value": 0.05}]
NOT_SWITCH = 'failure!~"switch:.*"'
WORST = "sfmix:backbone_failure_worst_ratio"


class Ids:
    def __init__(self):
        self.n = 0

    def __call__(self):
        self.n += 1
        return self.n


def _t(expr, legend="", refid="A", instant=False):
    t = {"refId": refid, "datasource": DS_PROM, "expr": expr, "legendFormat": legend}
    if instant:
        t.update(instant=True, range=False, format="table")
    return t


def _ts(pid, title, targets, grid, unit, description="", steps=None, stack=False, legend=True,
        max_val=None):
    custom = {"lineWidth": 1, "fillOpacity": 10 if stack else 0, "showPoints": "never",
              "spanNulls": 600000, "drawStyle": "line"}
    if stack:
        custom["stacking"] = {"mode": "normal", "group": "A"}
    d = {"unit": unit, "custom": custom, "color": {"mode": "palette-classic-by-name"}}
    if steps:
        d["thresholds"] = {"mode": "absolute", "steps": steps}
        custom["thresholdsStyle"] = {"mode": "dashed"}
    if max_val is not None:
        d["max"] = max_val
    return {
        "id": pid, "type": "timeseries", "title": title, "description": description,
        "gridPos": grid, "datasource": DS_PROM, "targets": targets, "interval": "1m",
        "fieldConfig": {"defaults": d, "overrides": []},
        "options": {"legend": {"showLegend": legend, "displayMode": "table", "placement": "right",
                               "calcs": ["lastNotNull", "max"]},
                    "tooltip": {"mode": "multi", "sort": "desc"}},
    }


def _stat(pid, title, expr, grid, unit, description="", steps=None, decimals=None):
    d = {"unit": unit, "color": {"mode": "thresholds"},
         "thresholds": {"mode": "absolute", "steps": steps or NEUTRAL}}
    if decimals is not None:
        d["decimals"] = decimals
    return {
        "id": pid, "type": "stat", "title": title, "description": description,
        "gridPos": grid, "datasource": DS_PROM, "targets": [_t(expr)], "interval": "1m",
        "maxDataPoints": 200, "fieldConfig": {"defaults": d, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "graphMode": "area",
                    "colorMode": "value", "textMode": "value", "justifyMode": "center"},
    }


def _table(pid, title, targets, grid, description="", rename=None, unit="percentunit", steps=None,
           sort=None):
    org = {"excludeByName": {"Time": True}, "renameByName": rename or {}}
    transforms = [{"id": "merge", "options": {}}, {"id": "organize", "options": org}]
    d = {"unit": unit, "custom": {"align": "auto", "cellOptions": {"type": "color-text"}}}
    if steps:
        d["thresholds"] = {"mode": "absolute", "steps": steps}
        d["color"] = {"mode": "thresholds"}
    return {
        "id": pid, "type": "table", "title": title, "description": description, "gridPos": grid,
        "datasource": DS_PROM, "targets": targets, "transformations": transforms,
        "fieldConfig": {"defaults": d, "overrides": []},
        "options": {"showHeader": True, "cellHeight": "sm",
                    "sortBy": [{"displayName": sort, "desc": True}] if sort else []},
    }


def _row(pid, title, y):
    return {"id": pid, "type": "row", "title": title, "collapsed": False, "panels": [],
            "gridPos": {"h": 1, "w": 24, "x": 0, "y": y}}


def backbone_dashboard():
    nid = Ids()
    p, y = [], 0
    p.append({"id": nid(), "type": "text", "title": "", "gridPos": {"h": 2, "w": 24, "x": 0, "y": y},
              "options": {"mode": "markdown", "content":
                  "Measured demand between switches, routed the way OSPF routes it with each single "
                  "link, circuit, shared-risk group and switch failed (design doc 021). "
                  "**Limit: no link above 80% at 30-day p95 after any single failure**, switches "
                  "excluded. Trust the failure results only while the model stays within 5% of the "
                  f"port counters. Latest run in detail: [portal failure model]({PORTAL})."}})
    y += 2

    p.append(_row(nid(), "Under failure", y)); y += 1
    stats = [
        ("Worst link, any failure, now", f"max({WORST}{{{NOT_SWITCH}}})", "percentunit", LOAD_STEPS,
         "Highest predicted link load over link speed across every single failure except a switch, "
         "latest run."),
        ("Worst, 30-day p95", f"max(quantile_over_time(0.95, {WORST}{{{NOT_SWITCH}}}[30d]))",
         "percentunit", LOAD_STEPS, "The planning number: 30-day p95 of the worst link, per failure, "
         "then the highest. Fills in over the first 30 days."),
        ("Failures over 80% now", f"count({WORST}{{{NOT_SWITCH}}} > 0.8) or vector(0)", "none", None,
         "Single failures (switches excluded) that would put some link above 80% right now."),
        ("Traffic with no path, worst failure", f'max(sfmix_backbone_failure_cut_bps{{{NOT_SWITCH}}})',
         "bps", None, "Demand between switches left with no path, for the worst failure "
                      "(a switch that loses all its links, not switch failures themselves)."),
        ("Model vs counters", "sfmix_backbone_model_error_ratio", "percentunit", ERROR_STEPS,
         "Sum over every link and direction of |predicted - measured| over the sum measured, with "
         "nothing failed. Above 5%: do not trust the failure results."),
        ("Model last ran", "time() - sfmix_backbone_failure_timestamp_seconds", "s", None,
         "Seconds since the portal's failure model last wrote results (every 5 minutes)."),
    ]
    for i, (title, expr, unit, steps, desc) in enumerate(stats):
        p.append(_stat(nid(), title, expr, {"h": 4, "w": 4, "x": 4 * i, "y": y}, unit, desc, steps,
                       decimals=1 if unit == "percentunit" else None))
    y += 4
    p.append(_ts(nid(), "Worst link load after each failure (top 10)",
                 [_t(f"topk(10, {WORST}{{{NOT_SWITCH}}})", "{{failure}}")],
                 {"h": 10, "w": 24, "x": 0, "y": y}, "percentunit",
                 "Each line is one failure: the most loaded surviving link. Ranked per step.",
                 steps=LOAD_STEPS))
    y += 10
    p.append(_table(nid(), "Per failure: 30-day p95 and now",
                    [_t(f"quantile_over_time(0.95, {WORST}{{{NOT_SWITCH}}}[30d])", refid="A", instant=True),
                     _t(f"{WORST}{{{NOT_SWITCH}}}", refid="B", instant=True)],
                    {"h": 10, "w": 12, "x": 0, "y": y},
                    "Worst surviving link per failure. Names: link:<ends>, circuit:<id>, srlg:<group or "
                    "open proposal>.",
                    rename={"failure": "Failure", "Value #A": "30-day p95", "Value #B": "Now"},
                    steps=LOAD_STEPS, sort="30-day p95"))
    p.append(_table(nid(), "Switch failures (left out of the limit)",
                    [_t(f'{WORST}{{failure=~"switch:.*"}}', refid="A", instant=True),
                     _t('sfmix_backbone_failure_cut_bps{failure=~"switch:.*"}', refid="B", instant=True)],
                    {"h": 10, "w": 12, "x": 12, "y": y},
                    "Most participants connect to one switch; these show where a switch is a transit "
                    "point. Its own traffic is dropped, not counted as cut.",
                    rename={"failure": "Failure", "Value #A": "Worst link", "Value #B": "No path (bps)"},
                    steps=LOAD_STEPS, sort="Worst link"))
    y += 10

    p.append(_row(nid(), "Model against the counters (nothing failed)", y)); y += 1
    p.append(_ts(nid(), "Model error", [_t("sfmix_backbone_model_error_ratio", "error")],
                 {"h": 8, "w": 8, "x": 0, "y": y}, "percentunit",
                 "Doc 021 step 4 is done when this stays under 5% for a week.", steps=ERROR_STEPS,
                 legend=False))
    p.append(_table(nid(), "Per link and direction, latest run",
                    [_t("sfmix_backbone_model_predicted_bps", refid="A", instant=True),
                     _t("sfmix_backbone_model_actual_bps", refid="B", instant=True)],
                    {"h": 8, "w": 16, "x": 8, "y": y}, "Predicted from demand; actual from the sending "
                    "port's counters, 5-minute mean.",
                    rename={"link": "Link", "direction": "Direction", "Value #A": "Predicted",
                            "Value #B": "Actual"}, unit="bps", sort="Actual"))
    y += 8

    p.append(_row(nid(), "Demand between switches (sflow-demand)", y)); y += 1
    p.append(_ts(nid(), "Top 15 switch pairs",
                 [_t("topk(15, sfmix:backbone_demand_bps:by_pair)", "{{src}} → {{dst}}")],
                 {"h": 10, "w": 14, "x": 0, "y": y}, "bps",
                 "Traffic that enters the backbone at src and leaves at dst, every VLAN. Counted once, at dst."))
    p.append(_ts(nid(), "By VNI", [_t("sfmix:backbone_demand_bps:by_vni", "VNI {{vni}}")],
                 {"h": 10, "w": 10, "x": 14, "y": y}, "bps", "998 is the peering LAN.", stack=True))
    y += 10

    p.append(_row(nid(), "sflow-demand health", y)); y += 1
    p.append(_ts(nid(), "sFlow datagrams lost per switch", [_t("sfmix:sflow_demand_loss:ratio > 0",
                                                                "{{switch}}")],
                 {"h": 8, "w": 8, "x": 0, "y": y}, "percentunit",
                 "From sequence-number gaps: loss anywhere between the switch and sflow-demand. "
                 "The model scales up demand counted at a switch by this share."))
    p.append(_ts(nid(), "Samples by outcome",
                 [_t("sum(rate(sfmix_sflow_demand_samples_counted_total[5m]))", "counted"),
                  _t("rate(sfmix_sflow_demand_samples_skipped_total[5m]) > 0", "{{reason}}", "B")],
                 {"h": 8, "w": 8, "x": 8, "y": y}, "short",
                 "transit: sampled on the way, counted at its destination instead. not_vxlan / "
                 "not_ipv4: frames that are not backbone VXLAN."))
    p.append(_ts(nid(), "Errors and limits",
                 [_t("rate(sfmix_sflow_demand_datagrams_unknown_agent_total[5m])", "unknown agent"),
                  _t("rate(sfmix_sflow_demand_decode_errors_total[5m])", "decode errors", "B"),
                  _t("rate(sfmix_sflow_demand_table_drops_total[5m])", "table drops", "C"),
                  _t("sfmix_sflow_demand_table_entries / sfmix_sflow_demand_table_capacity", "table use", "D")],
                 {"h": 8, "w": 8, "x": 16, "y": y}, "short",
                 "Unknown agent: a switch sending sFlow that is not in the switch map (topology.py)."))
    y += 8

    return {
        "uid": UID, "title": "Backbone Capacity",
        "tags": ["sfmix-nms", "generated", "sflow", "capacity"], "timezone": "browser",
        "description": "Backbone load under single failures, the model's fit to the counters, "
                       "switch-to-switch demand (design doc 021). Generated by gen_nms_dashboards.py / "
                       "nms_backbone_dashboards.py — edits will be overwritten.",
        "schemaVersion": 39, "refresh": "", "editable": True, "graphTooltip": 1,
        "time": {"from": "now-7d", "to": "now"},
        "templating": {"list": []},
        "links": [{"title": "Portal failure model", "type": "link", "icon": "external link",
                   "url": PORTAL, "targetBlank": True}],
        "panels": p,
    }


def backbone_dashboards():
    return [backbone_dashboard()]
