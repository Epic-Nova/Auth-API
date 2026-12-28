# Privates Netzwerk-Inventar für Celestia Nova

Der Endpunkt verwaltet gemeinsam versionierte Standorte, Netze, Hosts, Schnittstellen und Dienste. Die aktuelle Plattform-Adminrolle wird für jeden Zugriff aus der Datenbank geprüft. Ein Workload-Token oder ein Token mit einer inzwischen entzogenen Rolle reicht nicht aus. Antworten sind privat und tragen `no-store`. Der Endpunkt ist aus dem öffentlichen Katalog und der veröffentlichten API-Beschreibung ausgeschlossen.

## Installation und Test

Die Migration auf `AuthConnection` legt die Tabelle `NetworkInventoryRevisions` an. Für eine vorbereitete Testumgebung mit den übrigen Migrationen dieses Branches gelten die folgenden Befehle. Vor einem Rollback die Revisionen sichern, da `down` die Tabelle entfernt.

```sh
vendor/bin/sail artisan migrate --database=AuthConnection --path=database/migrations/AuthConnection/2026_12_28_124437_create_network_inventory_revisions.php
vendor/bin/sail artisan test --compact tests/Feature/NetworkInventoryTest.php
```

Die automatisierten Tests verwenden SQLite im Speicher, simulieren die Tokenauflösung und prüfen die Rollen in den Testtabellen. Den MariaDB-Rollout und konkurrierende Schreibvorgänge mit echten Anmeldungen in Staging abnehmen.

## Vertrag

Nur per HTTPS über einen privaten Managementzugang mit Bearer-Sitzung und `Accept: application/json` verwenden. Bei POST zusätzlich `Content-Type: application/json` setzen. Die Drosselung liegt bei 30 Aufrufen pro Minute. Pro Anfrage sind höchstens 256 KiB zulässig.

| Aufruf | Verhalten |
| --- | --- |
| `GET /api/v1/network-admin/inventory` | Aktuellste Revision. Initial `{"revision":0,"inventory":null}` |
| `GET /api/v1/network-admin/inventory/1` | Historischer Stand, bei unbekannter Revision HTTP 404 |
| `POST /api/v1/network-admin/inventory` | Vollständigen Stand mit `expected_revision` anlegen. HTTP 201 mit neuer Revision, Akteur, Zeitpunkt, Bestand und Export |
| HTTP 409 | Ein anderer Admin hat gespeichert. Neu laden und Änderungen vergleichen |
| HTTP 422 | Fehlerpfad vor dem nächsten Versuch korrigieren |

Im folgenden Beispiel die UUID durch ein aktives Serverprofil ersetzen. Falls `InfrastructureBootstrap.service` vorliegt, muss der Dienst übereinstimmen.

```json
{
  "expected_revision": 0,
  "inventory": {
    "sites": ["frankfurt"],
    "networks": [
      {"id":"lab","site":"frankfurt","vrf":"private","vlan":12,"prefix":"10.12.0.0/24"}
    ],
    "hosts": [{"id":"workstation","site":"frankfurt","role":"developer"}],
    "interfaces": [
      {"id":"eth0","host_id":"workstation","network":"lab","ip":"10.12.0.4"}
    ],
    "services": [
      {"id":"auth-1","service":"auth-api","interface":"eth0","application_id":"12345678-1234-4234-8234-123456789abc",
       "environment":"development","deployment":"testing","tcp":[443],"udp":[],"local":true}
    ]
  }
}
```

Das Schema begrenzt Standorte auf 64, Netze und Hosts auf jeweils 256, Schnittstellen auf 512 und Dienste auf 128. IDs innerhalb einer Ressourcenliste sind eindeutig, Dienst-IDs pro Service. Für mehrere Hosts daher zum Beispiel `workstation-eth0` verwenden. Schnittstellen tragen eine IPv4- oder IPv6-Adresse und optional `mac`. Präfixe und Adressen dürfen sich innerhalb eines VRF nicht überschneiden. Der Server prüft Standort, Netzgrenzen, VLAN 1–4094 und Konflikte je Schnittstelle, Protokoll und Port. Für `local: true` sind nur registrierte Gateway-Dienste in development/testing zulässig. Der Präfix `cmd-` ist reserviert.

## Übergabe

1. Die aktuelle Antwort in einer geschützten Sitzung abrufen. Vollständige Inventare und historische Revisionen enthalten private Daten. Zugriff und Aufbewahrung begrenzen.
2. Nur `.export` mit `schema_version`, `instances` und `local_commands` geschützt zum DNS-Primary übertragen. Das Objekt enthält die Namen ohne Schnittstellenadressen. Der CLI-Befehl `--coredns-inventory` erzeugt eine Vorschau. Die Veröffentlichung am Primary separat freigeben.
3. Am Gateway nur die kontrollierte Liste `local_commands` ins vorhandene Routenmanifest übernehmen. Bestehende Upstreams, Probes und Health-Daten behalten. Die privaten Zieladressen unabhängig im VPN-Resolver freigeben.
4. Eine historische Revision bei Bedarf als neuen Stand einreichen. Ausgeschiedene Hosts, alte DNS-Einträge und Freigaben kontrolliert entfernen. Eine Inventarrevision entzieht keine laufenden Berechtigungen.

Das Inventar speichert keine DNS-Zonen oder Schlüssel. Der Zonenbestand bleibt über die Server-Attachments beim Primary. Automatische Verteilung von Inventaränderungen, Mandantentrennung, Freigaben, Rack- und Leitungsdaten sowie vollständiges Geräte- und Lebenszyklusmanagement bleiben offen.
