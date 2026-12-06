<div align="center">

# 📡 PCAP FORENSICS: WIFI, RDP AND A STOLEN CERTIFICATE

**`> ONE WIRELESS CAPTURE. FIVE ANSWERS. EVERYTHING DECRYPTED FROM SCRATCH.`**

![type](https://img.shields.io/badge/type-network%20forensics-2ec4b6?style=for-the-badge&labelColor=000000)
![tool](https://img.shields.io/badge/tooling-custom%20Python-2ec4b6?style=for-the-badge&labelColor=000000)
![decrypted](https://img.shields.io/badge/decrypted-WPA2%20%2B%20TLS%2FRDP-2ec4b6?style=for-the-badge&labelColor=000000)
![status](https://img.shields.io/badge/status-solved-2ec4b6?style=for-the-badge&labelColor=000000)

</div>

---

> Answers are masked as `[REDACTED]` in the text and blacked out in the screenshots.

## `$ whoami`

Write-up of a network forensics lab. The lab provides a single capture, `VanSpy.pcapng` (about 12.4 MB), taken from a WiFi interface in **monitor mode**. In the story, an attacker cracked a weak intern password to get a foothold on `INTERN-PC`, planted a backdoor, and opportunistically captured WiFi traffic on the office network.

Five answers had to be extracted from the capture:

1. The WiFi network name
2. The WiFi password
3. The suspicious tool used to extract a "juicy file"
4. The case number assigned to a report
5. The content of `yetikey1.txt`

## `$ cat findings.txt`

| # | Question | Answer |
|---|----------|--------|
| 1 | WiFi network name | `FreeWifiBFC` |
| 2 | WiFi password | `[REDACTED]` (a short, guessable holiday word) |
| 3 | Suspicious extraction tool | `mimikatz` |
| 4 | Case number | `[REDACTED]` |
| 5 | `yetikey1.txt` content | `[REDACTED]` (68 characters, pasted three times through the RDP clipboard) |

## 📑 Table of contents

- [🛠️ 1. Tooling constraint](#️-1-tooling-constraint)
- [📶 2. PCAPNG and 802.11 parsing, the SSID](#-2-pcapng-and-80211-parsing-the-ssid)
- [🔑 3. Cracking the WPA2-PSK passphrase](#-3-cracking-the-wpa2-psk-passphrase)
- [🔓 4. Decrypting the capture (CCMP/AES)](#-4-decrypting-the-capture-ccmpaes)
- [🐚 5. Reassembling TCP and finding the backdoor](#-5-reassembling-tcp-and-finding-the-backdoor)
- [🔐 6. Decrypting RDP/TLS with the stolen key](#-6-decrypting-rdptls-with-the-stolen-key)
- [📋 7. Clipboard archaeology](#-7-clipboard-archaeology)
- [🕒 Timeline](#-timeline)
- [🧾 Indicators](#-indicators)
- [🧭 MITRE ATT&CK mapping](#-mitre-attck-mapping)
- [💡 Lessons learned](#-lessons-learned)
- [🧰 Tools used](#-tools-used)

---

## 🛠️ 1. Tooling constraint

The environment had **no `tshark`, Wireshark, `capinfos` or `aircrack-ng`**, no `scapy`, `dpkt` or `pyshark`, and no network access to install them (`pip install` failed with DNS errors). Every step below was written from scratch in plain Python, using only the standard library plus the `cryptography` package for AES, PBKDF2 and RSA primitives, never for protocol logic.

With Wireshark available, the same results come from: `wlan.fc.type_subtype == 0x08` for beacons, the **IEEE 802.11 > WPA pre-shared key** option for decryption, and **RSA keys list** for the TLS stage.

## 📶 2. PCAPNG and 802.11 parsing, the SSID

A minimal PCAPNG block parser (Section Header, Interface Description and Enhanced Packet blocks) pulled out **45,243 raw frames**. The only interface uses linktype **127** (`DLT_IEEE802_11_RADIOTAP`): raw 802.11 frames with a radiotap header.

A small 802.11 MAC-header parser then classified every frame (management, control, data, subtype, ToDS/FromDS, protected flag) and read the SSID from the **3,903 beacon frames**.

**SSID: `FreeWifiBFC`**

![Recon and SSID](images/01-recon-ssid.png)

## 🔑 3. Cracking the WPA2-PSK passphrase

The capture holds two complete WPA2 **4-way handshakes** (one per client station) as 8 unencrypted EAPOL-Key frames. An EAPOL parser extracted the ANonce, SNonce, the AP and station MAC addresses and the Message-2 MIC of each handshake.

With no wordlist and no cracking tool, a WPA2-PSK cracker was written following the 802.11i key schedule:

```
PMK = PBKDF2-HMAC-SHA1(passphrase, ssid, 4096 iterations, 32 bytes)
PTK = PRF-512(PMK, "Pairwise key expansion",
              min(AA,SPA) || max(AA,SPA) || min(ANonce,SNonce) || max(ANonce,SNonce))
KCK = PTK[0:16]
MIC_check = HMAC-SHA1(KCK, EAPOL_msg2_with_MIC_zeroed)[0:16] == captured MIC
```

Instead of blindly trying a large wordlist, the candidate list was built from the lab's holiday theme plus a few common weak-password patterns. The passphrase was found almost immediately.

**WiFi password: `[REDACTED]`**

![Handshake and crack](images/02-wpa-handshake-crack.png)

## 🔓 4. Decrypting the capture (CCMP/AES)

With the passphrase known, the full PTK (and the 128-bit CCMP temporal key, `PTK[32:48]`) was derived for both stations. A CCMP decryptor was written from scratch:

- Nonce = priority || A2 || PN
- AAD = masked frame control || A1 || A2 || A3 || masked sequence number
- 8-byte MIC, using the `AESCCM` primitive for the AES-CCM math

Result: **all 20,629 encrypted data frames decrypted, 0 failures**, confirmed by every plaintext starting with the expected `AA AA 03 00 00 00` LLC/SNAP header.

![CCMP decryption](images/03-ccmp-decrypt.png)

## 🐚 5. Reassembling TCP and finding the backdoor

The decrypted 802.11 frames were turned back into Ethernet frames (using the ToDS/FromDS addressing rules) and reassembled into IPv4/TCP streams. Besides a large RDP session on port 3389, one small stream stood out:

```
10.1.1.1:4444  <->  10.0.0.3:35996
```

Port 4444 is a classic Metasploit-style reverse-shell port. Reassembling that stream in order shows a live PowerShell session as `INTERN-PC\Administrator`, in which the attacker:

1. Downloads `mimikatz` from GitHub and unzips it
2. Runs `mimikatz.exe privilege::debug token::elevate crypto::capi`
3. Runs `crypto::certificates /systemstore:LOCAL_MACHINE /store:"Remote Desktop" /export`, which exports the **private key behind the RDP TLS certificate** as a `.pfx` file
4. Base64-encodes the `.pfx` and exfiltrates it through the same shell

**Suspicious extraction tool: `mimikatz`**

![Backdoor and mimikatz](images/04-backdoor-mimikatz.png)

## 🔐 6. Decrypting RDP/TLS with the stolen key

The RDP session uses **Enhanced RDP Security (TLS)**, and the server picked cipher suite `0x009d` = `TLS_RSA_WITH_AES_256_GCM_SHA384`. This is a **static RSA key exchange with no forward secrecy**, so the private key that mimikatz stole is exactly what is needed to passively decrypt the whole session after the fact.

The exfiltrated base64 blob was decoded back into a `.pfx` and opened with OpenSSL using mimikatz's default export password (`mimikatz`):

```bash
openssl pkcs12 -in cert.pfx -nocerts -nodes -out key.pem -passin pass:mimikatz
```

From there a small TLS 1.2 implementation was written:

1. RSA PKCS#1 v1.5 decrypt the `ClientKeyExchange` to recover the pre-master secret.
2. Derive `master_secret` and the AES-256-GCM key block with the TLS 1.2 PRF (HMAC-SHA384, matching the cipher suite).
3. AES-GCM decrypt every TLS record in both directions, using the per-record sequence-number-based nonce.

Result: **100% of the RDP/TLS session decrypted** (5,623 of 5,623 client-to-server records and 1,785 of 1,785 server-to-client records).

![TLS and RDP decryption](images/05-tls-rdp-decrypt.png)

## 📋 7. Clipboard archaeology

Inside the decrypted RDP stream, Windows clipboard redirection (**CLIPRDR**) carries copied text as UTF-16LE. Searching for that pattern:

```bash
grep -a UTF16 s2c_decrypted.bin | grep -iE 'case|key'
```

surfaced everything the lab was after:

- A short clipboard copy of exactly 7 characters, the case number `[REDACTED]`, pasted around the email content.
- An email body, pasted from a local `secret.txt.txt` with `Set-Clipboard -value (Get-Content .\Desktop\secret.txt.txt)` (seen earlier in the client-to-server PowerShell history), thanking someone for looking into the case, with a browser tab open on `mail.google.com`.
- A CLIPRDR file-list and RDPDR file-read referencing `yetikey1.txt`.
- The same 68-character string pasted **three times, byte-for-byte identical**: the actual content of `yetikey1.txt` (`[REDACTED]`).

![Clipboard findings](images/06-clipboard-findings.png)

> The terminal screenshots are renderings of the analysis output, produced because no GUI or Wireshark was available.

---

## 🕒 Timeline

| Stage | Event |
|-------|-------|
| Before capture | Weak intern password cracked, foothold on `INTERN-PC`, backdoor planted |
| During capture | Reverse shell on `4444`, mimikatz downloaded and run as `Administrator` |
| During capture | RDP certificate private key exported and exfiltrated as base64 |
| During capture | RDP session (TLS, static RSA) with clipboard traffic recorded |
| Analysis | WiFi cracked, 802.11 decrypted, backdoor found, RDP/TLS decrypted, clipboard read |

## 🧾 Indicators

| Type | Value |
|------|-------|
| WiFi SSID | `FreeWifiBFC` (3,903 beacons) |
| Capture | 45,243 frames, linktype 127 (radiotap), 20,629 encrypted data frames |
| Backdoor | `10.1.1.1:4444 <-> 10.0.0.3:35996` |
| Host / user | `INTERN-PC`, `INTERN-PC\Administrator` |
| Tool | `mimikatz.exe` 2.2.0 x64 (`crypto::certificates ... /export`) |
| Exported file | `LOCAL_MACHINE_Remote Desktop_0_INTERN-PC.pfx` (default export password `mimikatz`) |
| TLS | `TLS_RSA_WITH_AES_256_GCM_SHA384` (`0x009d`), no forward secrecy |
| Exfiltrated file | `yetikey1.txt` (via RDP clipboard) |

## 🧭 MITRE ATT&CK mapping

| Technique | ID | Where |
|-----------|----|-------|
| OS Credential Dumping | T1003 | mimikatz run on `INTERN-PC` |
| Steal or Forge Authentication Certificates | T1649 | Export of the RDP certificate private key |
| Remote Services: Remote Desktop Protocol | T1021.001 | The captured RDP session |
| Command and Scripting Interpreter: PowerShell | T1059.001 | Reverse shell session on port 4444 |
| Non-Standard Port | T1571 | Reverse shell on `4444` |
| Exfiltration Over C2 Channel | T1041 | `.pfx` base64 over the same shell |
| Clipboard Data | T1115 | Content recovered from CLIPRDR |
| Network Sniffing | T1040 | Monitor-mode WiFi capture |
| Brute Force: Password Cracking | T1110.002 | WPA2 passphrase (defender-side cracking in this lab) |

## 💡 Lessons learned

- A WPA2 handshake is only as strong as the passphrase: a short, thematic, guessable word broke with a handful of targeted candidates and no wordlist.
- Enhanced RDP Security (TLS) is only as safe as the RSA key exchange behind it. With a static-RSA suite and a compromised private key (here through mimikatz's certificate export), the whole session, including clipboard traffic, can be decrypted from a passive capture. Prefer ECDHE suites, which give forward secrecy.
- Clipboard (CLIPRDR) traffic is a rich and often overlooked source of plaintext in an RDP capture: case numbers, email bodies and file contents all appeared in the clear once the session key was recovered.
- Default export passwords (`mimikatz`) make stolen `.pfx` files trivial to open. Protect certificate stores and monitor access to them.

## 🧰 Tools used

- Python 3 (standard library: `struct`, `hmac`, `hashlib`, `re`)
- `cryptography` package, only for raw AES-CCM, AES-GCM, RSA and PBKDF2 primitives
- `openssl pkcs12` to unwrap the exfiltrated `.pfx`
- PIL to render the terminal-style screenshots
- Everything else (PCAPNG and 802.11 parsing, WPA2 cracking, CCMP decryption, Ethernet and TCP reassembly, TLS 1.2 decryption) was custom Python written for this analysis

---

<div align="center">

**exploitcartel ⚡ the air carries everything, the key unlocks it**

</div>
