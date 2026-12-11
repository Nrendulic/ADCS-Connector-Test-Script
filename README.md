AD CS Connector Setup Test Script

This bash script is designed to test the configuration and network connectivity of the AD CS Connector for Jamf Pro. It verifies that the necessary components are correctly set up and that communication between the components works as expected. This script is a modified version of the ADCS Connector Test Script from the Jamf GitHub altered for greater usability.

Official Script:
Testing AD CS Connector with curl.sh: https://github.com/jamf/ol/tree/master/adcsc/Test

Purpose

The script helps to:

Test network connectivity to the AD CS Connector.
Verify that the computer or service account has the necessary permissions to request certificates from AD CS.
Provide a quicker testing process than running a full enrollment workflow in Jamf Pro.
Requirements

Operating System: macOS or Linux (Preffered)
Dependencies:
openssl
curl
Setup Instructions

**Installation of AD CS Connector:**
After installation, ensure you have the following:
client-cert.pfx: Client certificate file.
adcs-proxy-ca.cer: CA certificate file.
PFX/P12 password: The password obtained during the PowerShell installation process.

**Script Configuration:**
Place the client-cert.pfx and adcs-proxy-ca.cer files in the same directory as this script.
Assign the PFX password to the clientPfxPassword variable in the script.

**Running the Script:**
Update the script settings, including ADCS_CA_hostname, ADCS_CA_InstanceName, ADCS_CA_template, and CONNECTOR_HOSTPORT.
Execute the script in the terminal.
Script Overview

Settings: The script's settings include the hostname of the CA server, the instance name, the certificate template, and the paths to the necessary certificate files.

**Procedure:**
The script tests connectivity to the AD CS Connector and verifies the server and client certificates.
It creates a Certificate Signing Request (CSR) and sends it to the AD CS Connector.
It retrieves the signed certificate and combines it with the private key into a P12 file.

**Important Notes:**

Security: The client certificate and password are sensitive information. Do not store or share them insecurely.

Testing Environment: This script is for testing purposes only. Ensure to reconfigure the setup for production use and regenerate the client certificates.

**Disclaimer:** This script is provided as-is without any warranty. The user assumes all risks associated with its use.

<!-- adcsc_diagnose -->

## adcsc_diagnose.sh: layered diagnostic

`adcsc_diagnose.sh` is a newer, standalone diagnostic. It talks to the AD CS Connector directly, without Jamf Pro, one layer at a time, shows the raw data at each step, and names the first layer that fails:

| # | Layer | What it checks |
|---|---|---|
| 1 | Local inputs | `adcs-proxy-ca.cer` and `client-cert.pfx` from the Connector installer: format, expiry, key match |
| 2 | DNS | The Connector host name resolves |
| 3 | TCP | The port is reachable |
| 4 | TLS | Protocol, cipher, certificate chain, SNI, client-certificate request |
| 5 | Trust | The live certificate matches or chains to `adcs-proxy-ca.cer`, and the host name matches it |
| 6 | Client auth | IIS demands a client certificate and accepts the Connector's (GET probes only, nothing reaches the CA) |
| 7 | Connector / CA | Submits a test CSR and decodes the CA's answer and error codes |
| 8 | Retrieval | Fetches the issued certificate by request ID |
| 9 | Issued certificate | Subject, EKU, template, CRL/AIA, key match, chain |

It keeps going after a failure whenever later checks still tell you something, then prints a summary. It decodes common `CR_DISP_*` statuses, AD CS HRESULTs (for example `0x80094011`, `0x800706BA`) and IIS sub-status codes, and detects the IIS TLS 1.3 client-certificate reset.

**Usage**

1. Put `adcs-proxy-ca.cer` and `client-cert.pfx` next to the script.
2. Edit the SETTINGS block at the top: CA host name, CA instance name, template, Connector host and port.
3. Run it, passing the PFX password in an environment variable (or omit it to be prompted, input hidden):

   ```bash
   ADCSC_CLIENT_PFX_PASSWORD='...' ./adcsc_diagnose.sh
   ```

Exit codes: `0` all passed, `2` warnings only, `1` at least one failure.

Requires bash 3.2 or later, `openssl` (or LibreSSL) and `curl`; `jq`, `osascript` or `python3` for JSON.

Every run writes a log and all raw artifacts (curl traces, `s_client` output, CSR, issued certificate) to an `ADCSC-diag-<timestamp>` folder next to the script. No password is ever printed or logged. The folder does contain an unencrypted **test** private key, so delete it when you are done; `.gitignore` keeps it out of the repository.

For lab and troubleshooting use: it handles the Connector's client identity outside Jamf Pro. Against a production CA, consider re-running the Connector installer afterwards to issue a fresh client identity.
