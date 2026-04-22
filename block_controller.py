# Import base Ryu app manager
from ryu.base import app_manager

# Import OpenFlow event types
from ryu.controller import ofp_event

# Import dispatcher states
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER

# Decorator to register event handlers
from ryu.controller.handler import set_ev_cls

# OpenFlow 1.3 protocol
from ryu.ofproto import ofproto_v1_3

# Packet parsing libraries
from ryu.lib.packet import packet, ipv4
from ryu.lib.packet import tcp
import logging


# Main controller class
class DynamicBlockController(app_manager.RyuApp):

    # Specify OpenFlow version (required for Mininet)
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    # Initialization function
    def __init__(self, *args, **kwargs):
        super(DynamicBlockController, self).__init__(*args, **kwargs)

        # Track traffic per (src, dst)
        self.flow_count = {}

        # Threshold for blocking (you can change this)
        self.threshold = 10

        # Create file handler
        handler = logging.FileHandler('sdn_log.txt')
        # Set format
        formatter = logging.Formatter('%(asctime)s - %(message)s')
        handler.setFormatter(formatter)

        # Add handler to logger
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.INFO)


    # This function runs when switch connects to controller
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):

        # Get datapath (represents the switch)
        datapath = ev.msg.datapath

        # OpenFlow protocol reference
        ofproto = datapath.ofproto

        # Parser to create OpenFlow messages (like flow rules, actions, packets).
        parser = datapath.ofproto_parser

        # Match all packets (no condition)
        match = parser.OFPMatch()

        # Action: send packets to controller
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER)]

        # Install this rule in switch
        self.add_flow(datapath, 0, match, actions)


    # Function to add flow rule into switch
    def add_flow(self, datapath, priority, match, actions):

        # Get protocol and parser
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Define instruction: apply actions
        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS, actions)]

        # Create flow modification message
        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst)

        # Send flow rule to switch
        datapath.send_msg(mod)


    # This function handles incoming packets from switch
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        chk=False
        # Extract message
        msg = ev.msg

        # Get switch datapath
        datapath = msg.datapath

        # Parser and protocol
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto


        pkt = packet.Packet(msg.data)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)

        # Check if the packet has an IP layer
        if ip_pkt:
            src_ip = ip_pkt.src
            dst_ip = ip_pkt.dst

            # If the packet has a TCP layer
            if tcp_pkt:
                dst_port = tcp_pkt.dst_port

                # Block HTTP (port 80)
                if dst_port == 80:
                    self.logger.info("Blocking HTTP traffic from %s", src_ip)

                    match = parser.OFPMatch(
                        ipv4_src=src_ip,
                        ip_proto=6,  # TCP
                        tcp_dst=80
                    )

                    actions = []  # DROP

                    self.add_flow(datapath, 20, match, actions)
                    return
                else:
                    chk=True
            if(chk==False):

                # Create a key for flow tracking
                key = (src_ip, dst_ip)

                # Initialize counter
                if key not in self.flow_count:
                    self.flow_count[key] = 0

                # Increment count
                self.flow_count[key] += 1

                self.logger.info("Traffic %s -> %s count=%d",
                                src_ip, dst_ip, self.flow_count[key])
            


                key = (src_ip, dst_ip)

                # Initialize counter
                if key not in self.flow_count:
                    self.flow_count[key] = 0

                # Increment count
                self.flow_count[key] += 1

                self.logger.info("Traffic %s -> %s count=%d",
                                src_ip, dst_ip, self.flow_count[key])

                # Dynamic Flood Detection (per pair)
                if self.flow_count[key] > self.threshold:
                    self.logger.info("Blocking %s -> %s due to flooding",
                                    src_ip, dst_ip)

                    match = parser.OFPMatch(ipv4_src=src_ip,
                                            ipv4_dst=dst_ip)
                    actions = []  # DROP

                    self.add_flow(datapath, 10, match, actions)
                    return

        # Default behavior: flood packet (like switch)
        #Send packet out to all ports
        actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]

        # Send packet out
        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=msg.match['in_port'],
            actions=actions,
            data=msg.data)

        # Execute action
        datapath.send_msg(out)