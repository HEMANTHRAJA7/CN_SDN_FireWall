# ryu_sdn_firewall.py
#
# REST:
#   POST   /ban   {"ip":"10.0.0.x"}  -> install DROP rules (src OR dst)
#   DELETE /unban {"ip":"10.0.0.x"}  -> remove those DROP rules

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

from flask import Flask, request, jsonify
import threading

api = Flask(__name__)

_controller = None
_datapath = None

@api.route("/ban", methods=["POST"])
def api_ban():
    if not _controller:
        return jsonify({"status":"error","message":"controller not ready"}),503
    data = request.get_json(silent=True) or {}
    ip = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"status":"error","message":"missing ip"}),400
    ok,msg = _controller.install_drop_rules(ip)
    return jsonify({"status":"ok" if ok else "error","message":msg,"ip":ip}), (200 if ok else 503)

@api.route("/unban", methods=["DELETE"])
def api_unban():
    if not _controller:
        return jsonify({"status":"error","message":"controller not ready"}),503
    data = request.get_json(silent=True) or {}
    ip = (data.get("ip") or "").strip()
    if not ip:
        return jsonify({"status":"error","message":"missing ip"}),400
    ok,msg = _controller.remove_drop_rules(ip)
    return jsonify({"status":"ok" if ok else "error","message":msg,"ip":ip}), (200 if ok else 503)

def run_rest():
    api.run(host="127.0.0.1", port=6001, debug=False, use_reloader=False)

class SDNFirewall(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        global _controller
        _controller = self
        threading.Thread(target=run_rest, daemon=True).start()
        self.logger.info("Ryu SDN Firewall booted – REST on 127.0.0.1:6001")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        global _datapath
        _datapath = ev.msg.datapath
        dp = _datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser

        # Table-miss → send to controller (optional)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=0, match=match, instructions=inst))

        # Default allow (normal switching) so baseline connectivity works
        match_allow = parser.OFPMatch()
        actions_allow = [parser.OFPActionOutput(ofp.OFPP_NORMAL)]
        inst_allow = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions_allow)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=1, match=match_allow, instructions=inst_allow))

        self.logger.info("Switch connected – default allow installed")

    # --- helpers ---
    def _dp_ready(self):
        return _datapath is not None

    # --- programmable rules ---
    def install_drop_rules(self, ip):
        if not self._dp_ready():
            return False, "datapath not ready"
        dp = _datapath
        parser = dp.ofproto_parser
        # drop src=ip and dst=ip
        match1 = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
        match2 = parser.OFPMatch(eth_type=0x0800, ipv4_dst=ip)
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=200, match=match1, instructions=[]))
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=200, match=match2, instructions=[]))
        self.logger.info("DROP installed for %s", ip)
        return True, "drop installed"

    def remove_drop_rules(self, ip):
        if not self._dp_ready():
            return False, "datapath not ready"
        dp = _datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        match1 = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
        match2 = parser.OFPMatch(eth_type=0x0800, ipv4_dst=ip)
        dp.send_msg(parser.OFPFlowMod(datapath=dp, command=ofp.OFPFC_DELETE,
                                      out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY, match=match1))
        dp.send_msg(parser.OFPFlowMod(datapath=dp, command=ofp.OFPFC_DELETE,
                                      out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY, match=match2))
        self.logger.info("DROP removed for %s", ip)
        return True, "drop removed"
