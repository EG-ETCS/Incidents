# Website-Based iPhone Malware Attacks (Coruna and DarkSword) and WhatsApp's Forced iOS Updates
![alt text](images/iPhone.png)

**iOS Malware**{.cve-chip}  
**Website-Based Exploitation**{.cve-chip}  
**Mobile Supply-Chain Attacks**{.cve-chip}

## Overview

WhatsApp told iPhone users on November 30 to update iOS after malware was found infecting phones running older versions. WhatsApp said a flaw in older iOS versions lets malware compromise an iPhone simply by visiting a malicious website, without a download or click and without further user interaction.

Telegram CEO Pavel Durov and Trust Wallet issued similar warnings. Neither WhatsApp nor Telegram named a threat in their warnings. Reporting indicates that the activity is likely connected to two iOS exploit kits, Coruna and DarkSword, both associated with malware that steals information and cryptocurrency wallet data. WhatsApp has not confirmed the link.

This is an ongoing, multi-campaign mobile threat involving several related delivery operations rather than one incident or a single actor.

## Technical Specifications

| **Attribute** | **Details** |
|---------------|-------------|
| **Threat Type** | Website-based iOS compromise and mobile malware delivery |
| **Primary Exploit Kits** | Coruna and DarkSword |
| **Coruna Target Range** | iOS 13.0 through 17.2.1 |
| **DarkSword Target Range** | iOS 18.4 through 18.7 |
| **Reported Infection Method** | Browser or in-app page loads a compromised script or malicious ad; eligible iPhones receive an exploit chain without further action |
| **Optimizely Root Cause** | CVE-2026-132224 (CVSS 7.1) in a legacy free-trial sign-up flow |
| **CVE Status** | No CVE identifiers were provided for the iOS flaws referenced in WhatsApp's warning |
| **Delivery Methods** | Malicious ads, watering-hole attacks, phishing, hijacked domains, and compromised third-party scripts |
| **Criticality** | High |

## Affected Products

- iPhones running vulnerable older iOS versions
- iPads exposed to Coruna or DarkSword delivery chains
- Applications and accounts available on compromised phones, including WhatsApp
- Websites using compromised analytics, advertising, A/B-testing, or widget providers
- Optimizely customers affected by unauthorized JavaScript injection

No specific iPhone model list or complete infection count was established in the supplied report.

## Attack Scenario

1. A user visits a page or loads an in-app feed containing a compromised third-party script, hijacked analytics domain, or malicious advertising element.
2. The script fingerprints the visitor's iPhone and iOS version.
3. Eligible devices are redirected to staging infrastructure serving Coruna or DarkSword.
4. The exploit chain runs with no additional download or click.
5. Malware steals credentials, messages, payment card data, or cryptocurrency wallet information.
6. Stolen credentials may be sold or used to access corporate networks.

## Impact Assessment

=== "Integrity"
    * Malware may manipulate applications and compromise authentication or wallet behavior
    * Cryptocurrency wallet addresses may be swapped to redirect transactions
    * Unauthorized JavaScript or scripts may alter website behavior

=== "Confidentiality"
    * Messages, credentials, payment card information, and wallet data may be stolen
    * Stolen credentials may expose corporate accounts and internal resources
    * Compromised phones place every application on the device at risk

=== "Availability"
    * WhatsApp logs out users when compromise is detected and requires an iOS update before sign-in
    * Vulnerable iPhone users may lose access to WhatsApp or related services until updated
    * The article does not provide a total infection count or evidence of widespread device bricking

## Mitigation Strategies

### Immediate Actions
- Update iOS to the latest available version
- Complete WhatsApp sign-out and sign-in flows only after applying the required iOS update
- Devices that cannot receive a current update should remain isolated from sensitive activity
- Rotate passwords and authentication material after suspected compromise
- Review cryptocurrency wallets for unauthorized address changes or transactions

### Short-term Measures
- Audit third-party scripts, analytics, A/B-testing, widget, and advertising providers
- Remove unneeded third-party integrations and monitor for unexpected script changes
- Optimizely customers should review projects for unauthorized JavaScript added through impersonated accounts
- Revoke active sessions and connected applications from potentially compromised accounts
- Alert users to unusual login locations and sensitive-account changes

### Monitoring & Detection
- Monitor for unexpected script changes or redirects on managed websites
- Investigate visits originating from compromised ad or analytics domains
- Use mobile threat detection for managed iPhone fleets
- Alert on wallet address changes, suspicious transfers, and unusual authentication activity
- Monitor for credentials leaked from mobile devices being used against corporate systems

### Long-term Solutions
- Implement strict third-party web-script governance and continuous integrity monitoring
- Apply a current iOS baseline to managed mobile devices
- Use phishing-resistant MFA or passkeys for corporate and financial accounts
- Maintain mobile incident-response procedures for credential rotation and device isolation
- Train users to recognize and report unexpected pop-ups, redirects, wallet prompts, and login requests

## Resources and References

!!! info "Security Reporting"
    - [WhatsApp to Force iPhone Users to Update iOS as Website-Based Malware Attacks Spread - The Hacker News](https://thehackernews.com/2026/12/whatsapp-to-force-iphone-users-to.html)

---

*Last Updated: December 2, 2026*
