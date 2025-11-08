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

## Run Steps

### 1) activate venv + run Ryu Controller (Terminal 1)

```bash
cd CN_Project
source ryu-env/bin/activate
cd main
python3.8 -m ryu.cmd.manager ryu_sdn_firewall.py
```

### 2) Run Flask (Terminal 2)

```bash
python3 app.py
```
### 3) Run mininet (Terminal 3)

```bash
sudo mn --topo single,3 --controller=remote,ip=127.0.0.1 --switch ovsk
```

### 4) Create Admin and students 


### 5) Check IP's (run in mininet)

```bash
dump
```
## Testing SDN Ban
Run the app and ban any user then try "pingall" command in mininet terminal.

## Result Proof Table

| Condition           | Ping Result        |
|--------------------|--------------------|
| Normal (not banned) | ✅ packets received |
| After SDN ban       | ❌ packets dropped  |


Testing SDN Ban




