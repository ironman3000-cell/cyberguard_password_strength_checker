# 🔒 CyberGuard - HTTPS Password Strength & Security Analyzer

A modern, responsive password security evaluation web application built with **Python**, **FastAPI**, and an interactive cyber-styled frontend running securely over **HTTPS (TLS 1.3)**.

---

## ✨ Features & Animations

- **🔐 End-to-End HTTPS / TLS Encryption**:
  - Automatically generates self-signed TLS certificates (`cert.pem` & `key.pem`) with Subject Alternative Names (SAN) for `localhost` and `127.0.0.1`.
  - Served via Uvicorn SSL engine on `https://localhost:8443`.
- **✨ Matrix / Decryptor Scrambler Animation**:
  - Generates passwords with an awesome hacker-terminal decryptor scrambler effect that reveals characters one by one.
- **🌌 Interactive Cyber Matrix Particle Canvas**:
  - Faint constellation particle nodes floating smoothly in the background, rendering via HTML5 Canvas.
- **🛡️ Dynamic Security Shield Indicator**:
  - SVG Cyber Shield that breathes and shifts glowing aura colors dynamically based on real-time password strength.
- **📊 Animated Score Counter**:
  - Number counter smoothly interpolates percentages ($0\% \to 85\%$) with fluid easing.
- **⚡ Shimmering Holographic Strength Meter**:
  - Multi-level bar with active light sweeps and glowing drop shadows.
- **🎉 Micro-Interactions**:
  - Bounce-pop animation on checklist items when criteria pass.
  - Shake animation when insecure patterns or common passwords are detected.
  - Particle burst when copying passwords to clipboard.
- **Brute-Force Crack Time Estimation**:
  - High-speed offline attacks (10 billion guesses/second) vs throttled online logins (100 attempts/second).

---

## 📁 Project Structure

```
password_checker/
├── main.py            # HTTPS FastAPI server & auto TLS certificate generation
├── checker.py         # Cryptographic entropy & vulnerability analysis engine
├── cert.pem           # TLS certificate (auto-generated)
├── key.pem            # RSA private key (auto-generated)
├── templates/
│   └── index.html     # Animated cyber UI & responsive frontend
├── start.bat          # 1-Click launcher opening https://localhost:8443
└── README.md          # Documentation
```

---

## ⚡ How to Run

### Option 1: Direct Command Line
Open your terminal inside this directory and run:
```bash
python main.py
```
Then visit: **`https://localhost:8443`**

### Option 2: 1-Click Launcher
Double-click `start.bat` on Windows. It will start the HTTPS server and automatically open the application in your browser.

> [!NOTE]
> Because the SSL certificate is locally generated for `localhost`, your browser will display a standard local development message (**"Your connection isn't private"**). Simply click **Advanced** -> **Proceed to localhost (unsafe)** to open the page.
