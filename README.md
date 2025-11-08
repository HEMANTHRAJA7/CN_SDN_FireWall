# SDN-Enabled Chatroom with Dynamic Firewall Enforcement (Ryu + Mininet + Flask)

## Overview
This project integrates **Software Defined Networking (SDN)** into a Flask + Socket.IO chat application.

Admin bans a user → the SDN controller (Ryu) installs DROP rules into the OpenFlow switch → the user’s IP is blocked at the network layer.  
This proves SDN gives stronger network-level security than normal backend banning.

---

## Stack

| Layer | Technology |
|------|------------|
| Application | Flask + Socket.IO |
| SDN Controller | Ryu (OpenFlow 1.3) |
| Virtual Topology | Mininet |
| Switch | Open vSwitch (OVS) |
| Optional Public URL | ngrok |

---



