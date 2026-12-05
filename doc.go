// OBLEScan — offline Bluetooth-LE scanner / enumerator.
//
// Parses a Bluetooth-LE capture you already collected (pcap/pcapng of HCI or
// advertising frames), enumerates advertising devices, decodes AD structures,
// company IDs and service UUIDs, classifies device type and flags privacy /
// tracking exposure (including AirTag-style trackers and trackability despite
// MAC randomization). It reads captures only — it does not scan, connect to, or
// transmit to any radio, and makes no network calls.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
