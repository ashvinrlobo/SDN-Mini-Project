# SDN-Based Dynamic Host Blocking System (Mininet + Ryu)

## Problem Statement

The objective of this project is to design and implement a **Software Defined Networking (SDN)** solution that dynamically detects and blocks suspicious network behavior using a centralized controller.

The system monitors traffic in real time and applies **flow-based rules** to restrict malicious communication based on:

* Traffic rate (flood detection)
* Protocol type (HTTP blocking)
* Source–destination flow behavior

This project demonstrates:

* Controller–switch interaction
* Flow rule design using OpenFlow
* Dynamic network behavior control

---

## Technologies Used

* Mininet (network emulation)
* Ryu Controller (SDN controller)
* OpenFlow 1.3
* Python
* Wireshark (optional for packet analysis)

---

## Setup & Execution Steps

### 1. Activate Virtual Environment

```bash
source ryu-env/bin/activate
```

---

### 2. Run Ryu Controller

```bash
ryu-manager block_controller.py
```

---

### 3. Start Mininet Topology

```bash
sudo mn --controller=remote --switch=ovsk,protocols=OpenFlow13
```

---

### 4. Verify Connectivity

```bash
pingall
```

---

## Test Scenarios

---

### Scenario 1: Normal Communication (Allowed)

```bash
h1 ping -c 3 h2
```

Expected:

* Successful replies
* Low latency

**Screenshots:**
<img width="901" height="448" alt="image" src="https://github.com/user-attachments/assets/3cc89f75-400c-4e4c-8317-3a42c0729070" />

<img width="819" height="316" alt="image" src="https://github.com/user-attachments/assets/1c112e59-fbc1-4de9-a19d-cae63a3e6039" />

---

### Scenario 2: Dynamic Blocking (Flood Detection)

```bash
h1 ping h2
```

Expected:

* Initially works
* After threshold → fails

**Screenshots**

<img width="520" height="145" alt="image" src="https://github.com/user-attachments/assets/d0c53dee-f6f6-464f-b380-6ca626ce01fb" />



**Screenshot (Controller Logs):**

<img width="429" height="83" alt="image" src="https://github.com/user-attachments/assets/aa224a38-ed57-4ea7-b174-c91fa7f61cd7" />

---

### Scenario 3: Protocol-Based Blocking (HTTP)

Start server:

```bash
h2 python3 -m http.server 80
```

Test:

```bash
h1 curl http://10.0.0.2
```

Expected:

* Request blocked

**Screenshot:**

<img width="342" height="116" alt="image" src="https://github.com/user-attachments/assets/271f8106-6e34-47d5-b362-5842bb79a952" />


---

### Scenario 4: Allowed Traffic (HTTPS Simulation)

```bash
h2 python3 -m http.server 443
h1 curl http://10.0.0.2:443
```

Expected:

* Request succeeds

**Screenshot Placeholder:**

<img width="457" height="667" alt="image" src="https://github.com/user-attachments/assets/4921ff65-2d88-43f8-b97a-8b2779ab439c" />


---

## Flow Table Verification

```bash
sh ovs-ofctl -O OpenFlow13 dump-flows s1
```

Expected:

* Flow entries showing DROP rules

**Screenshot:**

<img width="951" height="40" alt="image" src="https://github.com/user-attachments/assets/b3cf41e0-b399-4fb2-9c79-1c107b1a7063" />


---


## Logging

The controller logs all important events including:

* Packet counts
* Detection of suspicious activity
* Blocking decisions

Logs are stored in:

```bash
sdn_log.txt
```

**Screenshot:**

<img width="688" height="256" alt="image" src="https://github.com/user-attachments/assets/5c34386b-43dd-434a-aaa6-6ee08534190d" />


---

## Wireshark Analysis

* Capture traffic on interface (`lo` or `any`)
* Apply filter:

```text
ip.addr == 10.0.0.1
```

Expected:

* Continuous packets before blocking
* No packets after blocking

**Screenshot:**

<img width="1105" height="373" alt="image" src="https://github.com/user-attachments/assets/4e3d586d-a63e-4a5f-913e-7b2c0a04ea2e" />


---

## Expected Output Summary

| Feature        | Expected Behavior     |
| -------------- | --------------------- |
| Normal Traffic | Allowed               |
| High Traffic   | Blocked dynamically   |
| HTTP Traffic   | Blocked               |
| HTTPS Traffic  | Allowed               |
| Flow Rules     | Installed dynamically |
| Throughput     | Drops after blocking  |

---

## Key Concepts Demonstrated

* SDN Architecture (Control Plane vs Data Plane)
* OpenFlow Match–Action Rules
* Packet-In Handling
* Dynamic Traffic Monitoring
* Flow-Level Security Enforcement

---

## References

1. Ryu SDN Framework Documentation
   https://ryu.readthedocs.io/

2. Mininet Documentation
   http://mininet.org/

3. OpenFlow Switch Specification
   https://opennetworking.org/

4. Course Materials / Lecture Notes

---

## Conclusion

This project successfully demonstrates a **dynamic SDN-based security system** capable of:

* Detecting abnormal traffic behavior
* Enforcing real-time blocking policies
* Improving network security using centralized control

---
