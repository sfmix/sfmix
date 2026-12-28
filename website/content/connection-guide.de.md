---
title: "Verbindungsanleitung"
layout: "video-header"
video: "video/connection-guide-bg.mp4"
mobile_image: "img/mobile-fiber-cables.jpg"
---

<p class="lead">Möchten Sie sich mit SFMIX verbinden? So geht's.</p>

## Überblick

1. Lesen Sie die Preise und Anforderungen weiter unten
2. Schreiben Sie eine E-Mail an [tech-c@sfmix.org](mailto:tech-c@sfmix.org) mit Ihrer gewünschten Geschwindigkeit und Ihrem [Standort](/locations/); wir bestätigen die Port-Verfügbarkeit

   > **Tipp:** Verwenden Sie den Betreff „New Connection Request – [Name Ihrer Organisation]" und geben Sie Ihre PeeringDB-URL, die gewünschte Geschwindigkeit und Ihren bevorzugten Standort an. Wir antworten in der Regel innerhalb von 1–2 Werktagen.

3. Füllen Sie den [Mitgliedsantrag](https://goo.gl/forms/fiqOIjCP7QHYUG3i1) aus
4. SFMIX stellt Ihnen ein LOA/CFA aus, damit Sie beim Rechenzentrumsbetreiber einen Cross-Connect bestellen können
5. SFMIX weist Ihnen Ihre IPv4- und IPv6-Adressen zu
6. Ihre Leitung wird mit einem **Quarantäne-VLAN** verbunden — einer sicheren Umgebung, um Ihre Verbindung aufzubauen und die Konfiguration zu validieren, bevor Sie die Produktion berühren
7. Sobald alles bereit ist, verschiebt SFMIX Ihren Port in das produktive Peering-VLAN
8. Beginnen Sie mit dem Peering!

## Administrative Anforderungen

### Preise

{{< pricing >}}

### Abrechnung

- Jährliche Abrechnung (Kalenderjahr); keine monatliche Option
- Nur USD
- Zahlung (bevorzugte Reihenfolge): ACH, Überweisung, Scheck, Kreditkarte

## Logistische Anforderungen

- Mindestens ein Vertreter muss die [Mailingliste sfmix-members](https://lists.sfmix.org/postorius/lists/sfmix-members.lists.sfmix.org/) abonnieren. Rollenkonten werden empfohlen. Schreiben Sie an [tech-c@sfmix.org](mailto:tech-c@sfmix.org), um sich anzumelden.
- Diskussionen auf der Mailingliste sind vertraulich und auf Teilnehmer, Mitglieder und Sponsoren beschränkt.
- SFMIX wird von Freiwilligen betrieben. Alle Dienste erfolgen nach bestem Bemühen; es wird kein SLA zugesichert.
- Teilnehmer dürfen unabhängig von der Anzahl ihrer Ports nur an einem einzigen Standort peeren. SFMIX ist eine Peering-Struktur, kein Transportnetz.
- Kein ARP/ICMPv6-Spoofing und kein Mitschneiden von Datenverkehr.

## Technische Anforderungen

- **Nur Singlemode-Faser** — kein Kupfer oder Multimode-Faser. Den bevorzugten Typ je Geschwindigkeit finden Sie unter [Optiken](#optics).
- Eine öffentliche, von einer RIR zugewiesene ASN ist erforderlich ([RFC 1930](https://datatracker.ietf.org/doc/html/rfc1930), [RFC 6996](https://datatracker.ietf.org/doc/html/rfc6996)). Keine privaten ASNs.
- Ein gepflegter [PeeringDB](https://peeringdb.org/)-Eintrag ist erforderlich.
- **Eine MAC-Adresse pro logischer Verbindung.** Die Port-Sicherheit erlaubt vorübergehend 2 MACs für Router-Migrationen, langfristig jedoch nur 1.
- **Erlaubter Broadcast:** nur ARP und ICMPv6 ND. Keine RAs, kein CDP, DHCP oder STP.
- **LLDP:** SFMIX überträgt LLDP auf allen Teilnehmer-Ports, einschließlich der optischen Empfangsleistungswerte. Teilnehmer dürfen LLDP übertragen, sind dazu aber nicht verpflichtet.
- **Eine BGP-Sitzung mit dem [Looking Glass](https://lg.sfmix.org/) ist verpflichtend.** Sie dient ausschließlich dem Debugging — es werden keine Routen weiterverteilt und kein Datenverkehr ausgetauscht.
- Propagieren Sie die SFMIX-Peering-Subnetze (206.197.187.0/24, 2001:504:30::/64) nicht über Ihren Edge-Router hinaus. Verwenden Sie bei Bedarf ACLs.
- Keine statischen oder Standardrouten zu anderen Teilnehmern oder SFMIX-Ressourcen ohne Genehmigung.
- Peering mit dem [Route-Server](/route-servers/) wird empfohlen, ist aber nicht erforderlich.

## Optiken {#optics}

Ihre Optik muss mit der Optik auf der SFMIX-Seite der Verbindung kompatibel sein. Sofern nichts anderes vereinbart ist, planen Sie mit dem bevorzugten Typ für Ihre Port-Geschwindigkeit:

| Port-Geschwindigkeit | Bevorzugte Optik | Weitere Optionen |
|---|---|---|
| 10G | 10GBASE-LR | BiDi, nach Absprache |
| 100G | 100GBASE-LR4 | BiDi oder 100G-LR1, nach Absprache |
| 400G | 400GBASE-FR4 | — |

- **1G:** Wir stellen keine neuen 1G-Ports mehr bereit. Wenn Sie nur 1G Kapazität benötigen, verbinden Sie sich mit 10G über 10GBASE-LR, und wir begrenzen die Rate des Ports auf 1G. Bestehende 1G-Ports werden weiterhin unterstützt.
- **100G-LR1:** LR1 und LR4 sind nicht interoperabel, daher müssen beide Enden übereinstimmen. Fast alle unsere 100G-Ports sind LR4, und LR1 ist nur sehr begrenzt verfügbar. Fragen Sie uns, bevor Sie LR1-Optiken kaufen.
- **400G-FR4:** FR4 hat eine Reichweite von 2 km, im Gegensatz zu 10 km bei LR und LR4. Klären Sie die Verfügbarkeit von 400G-Ports mit uns, bevor Sie Optiken kaufen.
- **200 Paul DWDM mux:** Hier sind stattdessen durchstimmbare oder farbige DWDM-Optiken erforderlich. Siehe [Standorte](/locations/).

Wenn Sie einen anderen als den bevorzugten Typ verwenden möchten, schreiben Sie an [tech-c@sfmix.org](mailto:tech-c@sfmix.org), bevor Sie Optiken bestellen.

## LLDP & Überwachung der optischen Leistung

SFMIX-Switches übertragen [LLDP](https://de.wikipedia.org/wiki/Link_Layer_Discovery_Protocol) auf jedem Teilnehmer-Port. Zusätzlich zu den standardmäßigen LLDP-Informationen (Systemname, Port-Beschreibung) enthält jeder Frame die vom SFMIX-seitigen Transceiver gemessene optische Empfangsleistung, kodiert als [LLDP-MED](https://en.wikipedia.org/wiki/Link_Layer_Discovery_Protocol#LLDP-MED) Inventory TLV.

Dies ermöglicht es Ihnen, von Ihrem eigenen Router aus zu sehen, wie gut Ihr Sendelicht am SFMIX-Switch ankommt, ohne dass Sie uns für den Support kontaktieren müssen.

### Was angekündigt wird

Das LLDP-MED-Feld „Asset ID" trägt die Empfangsleistung in dBm:

- **Beispiel für Single-Lane-Optiken:** `dBm:-2.05`
- **Beispiel für Multi-Lane-Optiken:** `dBm:-7.60/-8.20/-6.79/-6.52` (ein Wert pro Lane)

### Anzeigen der Daten

Unter **Arista EOS**:

```
switch# show lldp neighbors Ethernet1 detail | grep 'Asset ID'
  - LLDP-MED Inventory Asset ID TLV: "dBm:-2.05"
```

Unter **Linux** (lldpd):

```
$ lldpcli show neighbors
  LLDP-MED:
    Inventory:
      Asset ID:     dBm:-2.05
```

Unter **Juniper Junos**:

```
user@router> show lldp neighbors interface xe-0/0/0
```

Suchen Sie auf anderen Plattformen nach LLDP-MED Inventory oder organisationsspezifisch definierten TLVs mit der OUI `00:12:BB`, Subtyp 11.

### Interpretation der Werte

Die Leistungswerte geben an, was der SFMIX-Transceiver von Ihrer Seite empfängt. Wenn die Werte gegen die Empfindlichkeitsschwelle des Transceiver-Empfängers absinken (typischerweise etwa −14 dBm bei LR4, −22 dBm bei ER4), benötigt Ihre Glasfaserinfrastruktur möglicherweise Aufmerksamkeit. Ein Wert von `dBm:-40.00` oder das Fehlen eines Asset-ID-TLV bedeutet, dass kein Licht erkannt wird.

Optische Leistung über LLDP wird derzeit nur an Arista-Edge-Ports unterstützt, was im Wesentlichen alle heutigen Peering-Ports abdeckt. Der Agent, der diese Daten einspeist, ist Open Source: [LldpDomAgent auf GitHub](https://github.com/sfmix/sfmix/blob/main/scripts/arista_eos/LldpDomAgent).
