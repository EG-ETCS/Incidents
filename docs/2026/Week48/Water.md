# US Water Sector Supply-Chain Exposure (Securin "Water Supply Chain Watch")
![alt text](images/Water.png)

**Water Sector Security**{.cve-chip}  
**Supply-Chain Exposure**{.cve-chip}  
**Industrial Control Systems**{.cve-chip}

## Overview

A Securin study of 236 technology vendors serving US drinking water, wastewater, and industrial water systems found almost twice as many vulnerabilities as public records show. Securin published the study as a new index called Water Supply Chain Watch. It includes 20 exploited flaws that are missing from CISA's Known Exploited Vulnerabilities (KEV) catalog.

This is a sector-level exposure study, not a single cyber incident. The article names no new breach, victim, or attacker. It does tie the findings to earlier real-world attacks on water systems, including intrusions that researchers suspect were the work of Iran-linked actors and that targeted more than 100 water systems across at least 12 states.

The central point is that attackers often do not need software bugs. Poorly secured internet-connected controllers and cellular modems can provide direct access to operational environments.

## Technical Specifications

| **Attribute** | **Details** |
|---------------|-------------|
| **Incident Type** | US water-sector supply-chain exposure assessment |
| **Study Scope** | 236 technology vendors serving drinking water, wastewater, and industrial water systems |
| **Water-Tagged Advisories** | 376 |
| **Federal ICS Advisories** | 4,014 |
| **Cataloged Exploited Vulnerabilities** | 1,792 |
| **Exploited Flaws Missing from KEV** | 20 |
| **Exposed Rockwell MicroLogix 1400 Controllers** | 791 across multiple US industries |
| **Observed Intrusion Technique** | Access through internet-facing PLCs or poorly secured cellular modems using default or missing passwords |
| **Attribution** | Iran-linked actors are suspected for the July intrusions; firm attribution was not established |
| **Criticality** | High |

## Affected Products

- Rockwell/Allen-Bradley programmable logic controllers
- Advantech industrial devices
- Schneider Electric industrial control systems
- Siemens industrial control systems
- ABB industrial control systems
- Unitronics PLCs
- Internet-exposed cellular modems used to reach PLCs

No specific model-level CVE list or affected victim utilities were identified in the supplied report.

## Attack Scenario

1. The attacker identifies PLCs or cellular modems reachable from the internet, often on mobile carrier networks.
2. The attacker connects using default or missing passwords or through a poorly secured modem, with no software exploit required.
3. The attacker uses the manufacturer's PLC programming software to connect to misconfigured controllers from leased, third-party-hosted infrastructure.
4. Malicious traffic targets PLC ports 44818, 2222, 102, and 502, or modem port 22.
5. The attacker gains control of a process controller; the resulting physical impact depends on the process it manages.

## Impact Assessment

=== "Integrity"
    * Unauthorized configuration changes may be made to PLC logic or control systems
    * Industrial processes may be manipulated if attackers can reach and control controllers
    * Misconfiguration or malicious control activity may undermine trusted process states

=== "Confidentiality"
    * Exposed systems may reveal network, device, and operational information
    * PLC and modem access may expose credentials and connected-infrastructure details
    * Poorly documented third-party modems can conceal additional entry points

=== "Availability"
    * Controller or modem compromise may disrupt water or industrial processes
    * Malicious traffic or unintended controller changes may interrupt operations
    * The supplied report did not establish a new service outage or water-quality effect

## Mitigation Strategies

### Immediate Actions
- Inventory and identify every cellular modem, including devices installed by contractors
- Confirm that no modem or controller is exposed directly to the open internet
- Change default and missing passwords on PLCs and associated remote-access equipment
- Block or restrict inbound traffic on PLC ports 44818, 2222, 102, and 502
- Restrict access to modem port 22

### Short-term Measures
- Place a gateway with MFA in front of modems and controllers
- Restrict access to PLC programming software and trusted management hosts
- Segment operational technology networks from enterprise and internet-facing networks
- Review and remove undocumented third-party connections
- Rotate credentials used for controller and modem administration

### Monitoring & Detection
- Monitor internet-facing ICS assets and carrier-network connections
- Alert on inbound traffic from foreign or unusual IP addresses
- Detect PLC configuration changes and unexpected programming sessions
- Monitor for authentication attempts against modem and controller interfaces
- Review WaterISAC, CISA, EPA, FBI, and vendor advisory feeds rather than relying on KEV alone

### Long-term Solutions
- Maintain a complete inventory of connected OT assets, cellular modems, and third-party-managed devices
- Apply secure configuration baselines to PLCs and remote-access gateways
- Use zero-trust access controls for operational technology administration
- Prioritize vulnerabilities based on exploitability and operational exposure, not advisory volume alone
- Include vendor supply-chain exposure in regular water-sector risk assessments

## Resources and References

!!! info "Security Reporting"
    - [The security of US water systems is even leakier than we thought - The Register](https://www.theregister.com/security/2026/11/25/the-security-of-us-water-systems-is-even-leakier-than-we-thought/5312243)

---

*Last Updated: December 2, 2026*
