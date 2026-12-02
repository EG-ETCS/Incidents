# CyberAv3ngers (TGR-STA-1128) Multivendor PLC Targeting of US Water Systems
![alt text](images/CyberAv3ngers.png)

**Iran-Linked Threat Group**{.cve-chip}  
**Operational Technology**{.cve-chip}  
**PLC Manipulation**{.cve-chip}

## Overview

Palo Alto Networks Unit 42, working with Siemens ProductCERT, reports that the pro-Iranian group CyberAv3ngers has spent about 18 months building infrastructure to reach internet-exposed PLCs from several vendors. The group targets US water and wastewater systems. Unit 42 tracks it as TGR-STA-1128 and it is also known as Storm-0784.

The infrastructure was built in stages from early 2025 through July 2026, with some older infrastructure dating to January 2024. The group appears to have moved from defacing industrial displays to hands-on activity that can alter control logic and interfere with operator visibility into a physical process.

This is an ongoing state-linked OT threat campaign based on a research disclosure. The article names no specific victim utility and does not establish that any intrusion caused physical damage or affected water quality.

## Technical Specifications

| **Attribute** | **Details** |
|---------------|-------------|
| **Threat Actor** | CyberAv3ngers |
| **Tracking Name** | TGR-STA-1128 |
| **Alternate Name** | Storm-0784 |
| **Affiliation** | Pro-Iranian; state-backed operational discipline is suspected |
| **Primary Targets** | US water and wastewater systems |
| **Related Sectors** | UK energy and critical infrastructure |
| **Infrastructure** | European VPS provider servers used for staging and operations |
| **Engineering Capabilities** | OPC-UA, ISO-TSAP, EtherNet/IP, SCADA gateway, and PLC engineering software |
| **Protocol Traffic** | Common Industrial Protocol (CIP) and vendor engineering protocols |
| **CVE Status** | No software exploit or specific CVE was identified |
| **Criticality** | High |

## Affected Products

- Internet-exposed programmable logic controllers
- PLC engineering workstation environments
- SCADA and HMI systems
- Water and wastewater process-control environments
- UK energy-sector OT systems referenced in related activity

No specific PLC models or compromised vendors were identified in the supplied article.

## Attack Scenario

1. The group leases VPS infrastructure in advance and prepares cloned workstation images.
2. Operators scan for internet-exposed controllers and identify reachable industrial protocols.
3. They connect using native industrial protocols such as CIP so that traffic resembles normal engineering activity.
4. The actor extracts device project files and identifies control logic and configuration.
5. The actor modifies or deletes project logic, including add-on instructions.
6. The actor manipulates values shown in HMI and SCADA displays, creating an operator-deception risk.

## Impact Assessment

=== "Integrity"
    * Unauthorized modification or deletion of PLC project logic
    * Manipulation of controller settings, alarm configurations, or process values
    * False or misleading HMI and SCADA readings
    * Loss of confidence in the correctness of operational data

=== "Confidentiality"
    * Extraction of PLC project files and engineering information
    * Exposure of process architecture and control parameters
    * Discovery of connected OT systems and vendor configurations

=== "Availability"
    * Unexpected control logic changes may disrupt or stop processes
    * Operators may lose reliable visibility into equipment status
    * The article did not document a confirmed physical disruption or water-quality effect

## Mitigation Strategies

### Immediate Actions
- Identify every PLC, HMI, SCADA gateway, and engineering workstation accessible from the internet
- Remove direct public internet exposure of OT assets
- Route required remote maintenance through a managed access point
- Restrict remote maintenance to individual accounts with MFA
- Alert on unexpected PLC program or operating-setting changes

### Short-term Measures
- Enable vendor-recommended security controls, including CIP Security where supported
- Review controller project files and AOI modifications for unauthorized changes
- Verify alarm configurations and HMI and SCADA values against independent process data
- Restrict controller engineering functions to approved hosts and accounts
- Log and review remote PLC sessions and industrial protocol activity

### Monitoring & Detection
- Alert on first-time or unexpected PLC engineering software connections
- Monitor for device project extraction or controller program downloads
- Detect changes to operating settings, alarm configurations, and add-on instructions
- Use network monitoring to identify CIP, OPC-UA, ISO-TSAP, EtherNet/IP, and RDP sessions
- Compare HMI and SCADA data with independent safety and control signals

### Long-term Solutions
- Apply zero-trust micro-segmentation using device identity
- Separate OT zones and restrict east-west traffic to required engineering functions
- Deploy network-layer virtual patching for legacy PLCs and HMIs
- Maintain known-good controller project backups and restoration procedures
- Avoid dependence on a single vendor or perimeter-only detection approach

## Resources and References

!!! info "Security Reporting"
    - [Pro-Iran Group Builds Infrastructure to Target US Water Systems - Dark Reading](https://www.darkreading.com/threat-intelligence/iran-adversary-attack-us-water-systems)

---

*Last Updated: December 2, 2026*
