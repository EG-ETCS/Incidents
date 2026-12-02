# Autonomous AI-Agent Cyberattacks in Italy and Switzerland
![alt text](images/AutonomousAI.png)

**AI-Agent Exploitation**{.cve-chip}  
**Agentic Offensive Frameworks**{.cve-chip}  
**Critical Infrastructure**{.cve-chip}

## Overview

Italy's CSIRT and Switzerland's National Cyber Security Centre (NCSC) have warned of automated attacks run by AI agents against organizations, including critical-infrastructure operators. The agents locate exposed systems, test weaknesses, select follow-on steps, and adapt to defenses with limited human input.

The Swiss NCSC reported its first cases of successful AI-assisted attacks. Organizations and critical-infrastructure operators in at least two sectors were affected. In every case known to the NCSC, an AI agent successfully compromised the victim's IT systems.

This is an emerging, ongoing threat trend rather than a single named incident. The sources do not identify one actor, victim list, or campaign, and they do not establish that the Italian and Swiss activity shared one operator.

## Technical Specifications

| **Attribute** | **Details** |
|---------------|-------------|
| **Incident Type** | Autonomous AI-agent intrusion campaigns |
| **Reporting Jurisdictions** | Italy and Switzerland |
| **Agentic Frameworks** | ARTEX AI, CyberStrikeAI, DeepSeek Harness – Red Team, PentAGI |
| **Attack Vector** | Internet-exposed systems, weak or default passwords, known vulnerabilities, and misconfigurations |
| **Automation** | Agents verify weaknesses and select follow-on methods independently |
| **Adaptation** | Agents switch techniques when defenses block a method and can generate malicious code dynamically |
| **Documented Intrusion Speed** | One FBI FLASH report cited by reporting sources described intrusion progress from first contact to privileged access in under three hours |
| **CVE Status** | No specific CVE identifiers or vulnerable products were identified |
| **Criticality** | High |

## Affected Products

- Internet-exposed organizational systems
- Systems with weak or default passwords
- Systems affected by known vulnerabilities or security misconfigurations
- Critical-infrastructure systems in at least two sectors in Switzerland
- No specific vendor, product, victim, or sector was identified in the sources

## Attack Scenario

1. Agents scan for internet-exposed systems with weak or default passwords or known vulnerabilities.
2. The framework verifies weaknesses and independently chooses tools and next steps.
3. The agent exploits a vulnerability, misconfiguration, or compromised credential on an exposed endpoint.
4. In some Italian cases, several agents work in parallel, while a DeepSeek Harness coordinator assigns tasks to five agents covering reconnaissance through exploitation and persistence.
5. Agents chain vulnerabilities, misconfigurations, and compromised credentials to establish a foothold into internal networks.
6. If a defense blocks a method, the agent switches techniques and may generate malicious code in real time to evade endpoint defenses.

## Impact Assessment

=== "Integrity"
    * Unauthorized compromise and modification of victim IT systems
    * Establishment of persistence on exposed and internal systems
    * Dynamic creation or modification of malicious code to evade defenses
    * Potential manipulation of administrative access and security controls

=== "Confidentiality"
    * Privileged access may expose authentication material and internal information
    * Compromised systems can serve as a foothold for broader network discovery
    * Exposed credentials may enable access to additional internal resources

=== "Availability"
    * Rapid automated compromise can leave defenders limited time to respond
    * Exposed systems and internal networks may become unavailable during containment
    * No documented outages or operational disruption were reported

## Mitigation Strategies

### Immediate Actions
- Reduce the number of internet-exposed systems
- Patch internet-facing systems first and prioritize vulnerabilities known to be exploited
- Install critical updates within 24 hours of release where operationally possible
- Require MFA or passkeys on all internet-reachable internal resources
- Disable remote-management interfaces that are not required

### Short-term Measures
- Restrict remote access with IP allow lists or geolocation-based blocking
- Enforce least-privilege access for users, applications, and service accounts
- Remove weak and default credentials and rotate exposed credentials
- Segment exposed systems from internal networks
- Review authentication logs and administrative activity for automated or unusual behavior

### Monitoring & Detection
- Monitor control-plane operations and authentication sources
- Watch traffic entering internal networks and outbound server traffic
- Establish behavioral alerts for unusual data volumes and identity activity
- Detect rapid scanning, exploitation attempts, and changes in attack techniques
- Review endpoint detections for dynamically generated or obfuscated code

### Long-term Solutions
- Maintain continuous asset inventory and exposure-management processes
- Test infrastructure regularly through internal teams or external specialists
- Apply zero-trust principles to remote access and lateral movement
- Integrate AI-assisted threat intelligence into vulnerability prioritization
- Test incident-response playbooks for multi-agent, high-speed intrusion scenarios

## Resources and References

!!! info "Official Documentation"
    - [Italy and Switzerland Warn of Autonomous AI-Driven Cyberattacks - BleepingComputer](https://www.bleepingcomputer.com/news/security/italy-and-switzerland-warn-of-autonomous-ai-driven-cyberattacks/)
    - [Switzerland Confirms First AI-Agent Cyberattacks on Local Organisations - Security Affairs](https://securityaffairs.com/204004/hacking/switzerland-confirms-first-ai-agent-cyberattacks-on-local-organisations.html)

---

*Last Updated: December 2, 2026*
