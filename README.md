# Padding Oracle Attack on CBC-Mode Encryption with Practical Exploitation and Defense Mechanisms

A complete cybersecurity project that demonstrates:
- A vulnerable AES-128-CBC service with a padding oracle
- A working padding oracle attack that recovers plaintext without the key
- A secure AES-256-GCM implementation that blocks the attack

## Team Members
- Vansh Agrawal (B23CS1077)
- Nitish Gupta (B23CS1046)
- Devansh Saini (B23CS1013)
- Neelesh Kumar (B23CS1042)

## Project Structure

```text
padding-oracle-project/
├── server/
│   ├── app.js
│   └── package.json
├── attacker/
│   ├── attack.py
│   └── requirements.txt
├── defense/
│   ├── app.js
│   └── package.json
├── docker/
│   └── Dockerfile
├── docker-compose.yml
└── README.md
```

## Objective

1. Show how padding-oracle leakage in CBC mode enables decryption of encrypted data.
2. Recover plaintext (for example `user=admin`) using only oracle responses.
3. Show how authenticated encryption (AES-256-GCM) and generic error handling prevent this attack.

## Real-World Relevance

Padding oracle vulnerabilities have historically affected real-world systems such as SSL/TLS implementations. These attacks demonstrate that even strong cryptographic algorithms can become insecure if implemented incorrectly. This project highlights the importance of secure error handling and authenticated encryption in modern applications.

## Vulnerable Server (`server/`)

- Runtime: Node.js + Express
- Cipher: AES-128-CBC
- IV: Random per encryption
- `GET /token`: returns encrypted token containing `user=admin`
- `POST /decrypt`: accepts `iv:ciphertext` and leaks oracle responses:
  - `Valid padding`
  - `Padding error`
  - `Other error`

This intentional information leakage forms the core vulnerability exploited in the attack.

## Attacker (`attacker/`)

- Runtime: Python 3
- Library: `requests`
- Implements full byte-by-byte padding-oracle attack on one block
- Uses correct CBC XOR logic and reverse-byte recovery
- Prints final recovered plaintext
- Default target: `http://localhost:3000`
- Demonstrates practical decryption of sensitive data without access to the secret key
- Override target with env var:

```bash
SERVER_URL=http://localhost:3002 python3 attacker/attack.py
```

## Defense Server (`defense/`)

- Runtime: Node.js + Express
- Cipher: AES-256-GCM (authenticated encryption)
- `GET /token`: returns encrypted `user=admin`
- `POST /decrypt`: accepts token and returns only generic failure on invalid input
- No padding-oracle leakage (`Invalid token` is returned for failures)

## How Padding Oracle Attack Works

In CBC decryption:

```text
P[i] = D(C[i]) XOR C[i-1]
```

If the server reveals whether padding is valid, an attacker can modify `C[i-1]` and query the server repeatedly. Valid/invalid padding responses allow recovery of `P[i]` byte-by-byte without knowing the key.

## Why Defense Works

AES-256-GCM adds integrity/authentication. Any ciphertext tampering fails authentication. The server also avoids detailed error messages. Without distinguishable oracle responses, the attack fails.

## Assumptions for the Attack

The padding oracle attack relies on the following assumptions:

- The server uses CBC-mode encryption.
- Padding is validated during decryption.
- The server leaks padding validity through distinguishable responses.
- The attacker can send multiple crafted ciphertexts.
- Authenticated encryption (e.g., AES-GCM) is not used.

If any of these assumptions are violated, the attack fails.

## Execution Guide

## How to Run Terminal in Linux

You can open a terminal in Linux using any of these methods:

- Keyboard shortcut: `Ctrl + Alt + T`
- App menu: search for `Terminal` and open it
- In current folder (file manager): right click and choose `Open in Terminal`

Basic terminal commands used in this project:

```bash
pwd                 # show current folder
ls                  # list files
cd <path>           # change directory
cd ..               # move one level up
clear               # clear terminal screen
```

Project navigation pattern:

```bash
cd /home/vansh/padding-oracle-project
```

### Option A: Docker (recommended for submission demo)

```bash
cd /home/vansh/padding-oracle-project
docker-compose up --build
```

Services:
- Vulnerable server: `http://localhost:3000`
- Defense server: `http://localhost:3001`

Run attacker in a second terminal:

```bash
cd /home/vansh/padding-oracle-project
pip install -r attacker/requirements.txt
python3 attacker/attack.py
```

### Option B: Local (without Docker)

Terminal 1 (vulnerable server):

```bash
cd /home/vansh/padding-oracle-project/server
npm install
npm start
```

Terminal 2 (defense server):

```bash
cd /home/vansh/padding-oracle-project/defense
npm install
PORT=3001 npm start
```

Terminal 3 (attacker):

```bash
cd /home/vansh/padding-oracle-project
pip install -r attacker/requirements.txt
python3 attacker/attack.py
```

## Execution Command Patterns

Use these patterns directly during evaluation/demo.

### Pattern 1: Full Local Run (default ports)

```bash
# Terminal 1
cd /home/vansh/padding-oracle-project/server
npm install
npm start

# Terminal 2
cd /home/vansh/padding-oracle-project/defense
npm install
PORT=3001 npm start

# Terminal 3
cd /home/vansh/padding-oracle-project
python3 attacker/attack.py
```

Expected attacker result includes:

```text
[✓] ATTACK SUCCESSFUL!
Recovered plaintext: user=admin
```

### Pattern 2: Local Run When Port 3000 Is Busy

```bash
# Terminal 1
cd /home/vansh/padding-oracle-project/server
PORT=3002 npm start

# Terminal 3 (attacker points to new port)
cd /home/vansh/padding-oracle-project
SERVER_URL=http://localhost:3002 python3 attacker/attack.py
```

### Pattern 3: Defense Validation Pattern

```bash
cd /home/vansh/padding-oracle-project
SERVER_URL=http://localhost:3001 python3 attacker/attack.py
```

Expected behavior: attack does not recover `user=admin` from the secure server.

### Pattern 4: Quick Endpoint Pattern

```bash
# vulnerable token
curl http://localhost:3000/token

# vulnerable oracle query
curl -X POST http://localhost:3000/decrypt \
  -H "Content-Type: application/json" \
  -d '{"token":"<iv:ciphertext>"}'

# defense token
curl http://localhost:3001/token
```

## Quick Verification Commands

Get vulnerable token:

```bash
curl http://localhost:3000/token
```

Oracle behavior check (vulnerable server):

```bash
curl -X POST http://localhost:3000/decrypt \
  -H "Content-Type: application/json" \
  -d '{"token":"<iv:ciphertext>"}'
```

Defense behavior check (tampered token should fail generically):

```bash
python3 - <<'PY'
import requests
base='http://localhost:3001'
token=requests.get(f'{base}/token',timeout=5).json()['token']
parts=token.split(':')
ct=list(parts[1])
ct[0]='0' if ct[0] != '0' else '1'
parts[1]=''.join(ct)
mod=':'.join(parts)
print(requests.post(f'{base}/decrypt',json={'token':mod},timeout=5).json())
PY
```

Expected: `{'success': False, 'message': 'Invalid token'}`

## Expected Results

1. Vulnerable server returns a token from `/token`.
2. Attacker script recovers plaintext and prints `user=admin`.
3. Secure server rejects tampered tokens with generic message and does not expose an oracle.

## Known Environment Notes

- If `docker` or `docker-compose` is missing, install Docker first.
- If `python3 -m venv` fails with `ensurepip is not available`, install your OS venv package.
- If pip is blocked by PEP 668 (`externally-managed-environment`), use a venv or run with available system `requests`.
- If port `3000` is already in use, run vulnerable server on another port:

```bash
cd /home/vansh/padding-oracle-project/server
PORT=3002 npm start

cd /home/vansh/padding-oracle-project
SERVER_URL=http://localhost:3002 python3 attacker/attack.py
```

### Fix for `.venv` Activation Failure

If `source /home/vansh/padding-oracle-project/.venv/bin/activate` fails, your venv may be incomplete (missing `activate` and `pip`).

Check:

```bash
ls /home/vansh/padding-oracle-project/.venv/bin
```

If `activate` is missing, recreate venv after installing system venv support:

```bash
sudo apt update
sudo apt install -y python3.12-venv

cd /home/vansh/padding-oracle-project
rm -rf .venv
python3 -m venv .venv
source .venv/bin/activate
pip install -r attacker/requirements.txt
```

If you cannot install packages with `sudo`, run attacker with system Python when `requests` is already available:

```bash
cd /home/vansh/padding-oracle-project
python3 attacker/attack.py
```

## Learning Outcomes

- Understanding real-world cryptographic vulnerabilities
- Importance of secure implementation over theoretical security
- Practical demonstration of attack and defense
- Experience with Docker-based reproducible environments

## Conclusion

This project demonstrates how subtle implementation flaws can break otherwise secure cryptographic systems, emphasizing the need for secure design, proper error handling, and the use of authenticated encryption in modern applications. This reinforces that security depends not only on strong algorithms but also on correct and secure implementation practices.

Last Updated: April 4, 2026