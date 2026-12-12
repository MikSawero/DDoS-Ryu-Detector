# 🛡️ SDN DDoS Detection & Mitigation System (Ryu + PyTorch Autoencoder)

An intelligent Software-Defined Networking (SDN) security system that detects and mitigates DDoS attacks in real time using deep learning anomaly detection. Built with the **Ryu SDN Controller** (OpenFlow 1.3), **PyTorch**, and simulated in **Mininet** with dynamic host scaling and realistic traffic profiles.

---

## 🚀 Overview

Traditional threshold-based DDoS detection struggles with fluctuating legitimate traffic (such as video streaming or large downloads). This project embeds an unsupervised **PyTorch Autoencoder** (`AdaptiveDDoSMonitor`) directly into the SDN control plane:

1. **Real-Time Telemetry Collection:** The Ryu controller polls OpenFlow 1.3 switch statistics (`flow_stats`) and extracts **7 behavioral flow features**:
   * `total_packets`, `total_bytes`, `duration_sec`
   * `flow_bytes_per_sec`, `flow_packets_per_sec`
   * `avg_packet_size`, `flows_count_of_src_ip`
2. **Unsupervised Anomaly Detection:** Incoming flow metrics are normalized using `MinMaxScaler` (`scaler.pkl`) and passed through a trained PyTorch Autoencoder (`ddos_model.pth`).
3. **3-Sigma Threshold Evaluation:** The model is trained exclusively on benign traffic (`label == 0`) for 2,500 epochs (`MSELoss`, `Adam`). The anomaly threshold (`threshold.txt` ≈ `0.03415`) is calibrated statistically as $\mu + 3\sigma$ of the reconstruction error.
4. **Automated Flow Mitigation:** When a host's reconstruction loss exceeds the threshold, the controller immediately installs drop rules on the OpenFlow switches and blocks the malicious source IP.

---

## 🌐 Mininet Testbed & Traffic Simulation (`topo_ddos.py`)

To validate detection accuracy against realistic network conditions, the custom Mininet environment simulates:
* **Topology:** 3 linear OpenFlow 1.3 switches (`s1`–`s3`) connected to 9 initial hosts (`10.0.0.1`–`10.0.0.9`) over 100 Mbps `TCLink` interfaces.
* **Dynamic Topology Scaling:** Every 3 simulation cycles (30s per cycle), a new host (`h10`, `h11`, ...) is dynamically attached to a random switch at runtime to test adaptability.
* **Mixed Traffic Profiles:** Active clients randomly generate benign traffic via `iperf` (`heavy_download`, `web_browsing` at 1 Mbps, `video_stream` UDP at 10 Mbps) alongside volumetric attacks via `hping3` (**UDP Flood** and **TCP SYN Flood** targeting port 80).

---

## 🛠️ Tech Stack

* **Language:** Python 3.8+
* **SDN & Networking:** Ryu Controller (OpenFlow 1.3), Mininet, Open vSwitch, `iperf`, `hping3`
* **Machine Learning & Data:** PyTorch, Scikit-learn (`MinMaxScaler`), Joblib, Pandas, NumPy

---

## 📂 Project Structure

```text
DDoS-Ryu-Detector/
    ├── src/
    │   ├── autoencoder.py       # PyTorch DDoSAutoencoder neural network architecture
    │   ├── model_training.py    # Model training script (2500 epochs), MinMaxScaler fitting & 3-sigma threshold
    │   └── ddos_detector.py     # Main Ryu SDN controller app (AdaptiveDDoSMonitor) with real-time mitigation
    ├── simulation/
    │   └── topo_ddos.py         # Custom Mininet topology with dynamic host addition & mixed traffic/attack generator
    ├── models/
    │   ├── ddos_model.pth       # Pre-trained PyTorch Autoencoder weights
    │   ├── scaler.pkl           # Fitted Scikit-learn MinMaxScaler artifact
    │   └── threshold.txt        # Calibrated reconstruction error threshold (0.03415)
    ├── data/
    │   └── data.csv             # Labeled dataset used for Autoencoder training
    ├── config/
    │   └── ryu.conf             # Ryu OpenFlow TCP listen port configuration (port 6653)
    ├── scripts/
    │   └── start.sh             # Automated startup script
    ├── tests/
    │   └── test_detector.py     # Automated unit & inference tests (pytest)
    ├── requirements.txt         # Python dependencies
    └── README.md
```

---

## ⚙️ Installation & Setup

### Prerequisites
* Linux environment (Ubuntu recommended)
* Python 3.8+
* System networking tools (`mininet`, `openvswitch-switch`, `iperf`, `hping3`):

```bash
sudo apt update && sudo apt install -y mininet openvswitch-switch iperf hping3
```

### Install Python Dependencies

```bash
pip install ryu torch scikit-learn pandas numpy joblib
```

---

## ▶️ Usage

### 1. Run the Full Simulation & Detection Pipeline
The `start.sh` script automatically cleans up lingering processes on port `6653`, resets Mininet (`mn -c`), launches `ryu-manager` in the background (logging to `ryu.log`), and starts the network simulation:

```bash
chmod +x start.sh
./start.sh
```

### 2. Monitor Real-Time Detection & Blocking
In another terminal, watch the controller logs as traffic flows and attacks are mitigated:

```bash
tail -f ryu.log
```

Example output from `ryu.log`:

```text
Autoencoder detected: 10.0.0.10 Loss: 0.3416
Autoencoder Blocked 10.0.0.10
Host 10.0.0.10 has been blocked
```

### 3. (Optional) Retrain the Autoencoder
To retrain the model on updated `data.csv` records and regenerate `ddos_model.pth`, `scaler.pkl`, and `threshold.txt`:

```bash
python3 model_training.py
```

---

## 📊 System Architecture

```text
[Mininet Topology (s1-s3, h1-h9 + dynamic hosts)]
        │  Benign (iperf) & Attack Traffic (hping3 UDP/SYN Flood)
        ▼
[Ryu SDN Controller - AdaptiveDDoSMonitor (ddos_detector.py)]
        │  Extract 7 Flow Features ──► Scale (scaler.pkl)
        ▼
[PyTorch Autoencoder (ddos_model.pth)]
        │  Compute MSE Reconstruction Loss vs threshold.txt (0.03415)
        ├──► Loss <= Threshold ──► Normal Traffic (Allow)
        └──► Loss >  Threshold ──► DDoS Detected ──► Block Source IP (OpenFlow Drop Rule)
```
