# OAuth-Scopes und Berechtigungen

Die Liste enthält 74 einzeln freigebbare Aktionen. Für jede Zeile gehören der **Scope der Anwendung** und die **Berechtigung des zustimmenden Kontos** zusammen. Bei einer Anfrage müssen auch die Zone und die konkrete Ressource passen. Die Audience für diese Freigaben ist `nova.grants`.

- `personal` gilt für das zustimmende Konto und seine eigenen Ressourcen.
- `network` gilt für das ausgewählte Netzwerk innerhalb der bestehenden Verwaltungsrechte.
- Bei zwei zulässigen Zonen gilt die Entscheidung nur für die gewählte Zone. Weitere Zonen wie Organisationen erfordern eine eigene Prüfung von Mitgliedschaft und Ressourcenzuordnung.

**Beispiel** für die Anzeige installierter Pakete in einem Netzwerk. Die Anwendung benötigt `com.epicnova.oauth.package.read`, das Konto `com.epicnova.permissions.oauth.package.read`. Zum Herunterladen einer Paketdatei ist eine eigene Freigabe für `package.download` erforderlich. Auch das Lesen von Mailmetadaten erlaubt keinen Zugriff auf Nachrichteninhalte.

## Betrieb

`GET /api/v1/oauth/grants/catalog` liefert die Zonen in `zones` und die Definitionen in `access`. Die Felder `type`, `action`, `scope`, `permission`, `label` und `zones` stammen aus dem [Auth-Katalog](../app/Services/OAuthGrantCatalog.php). Angezeigt werden nur verfügbare Ressourcen. Für eine Freigabe muss eine Rolle des Kontos den aktiven Scope enthalten. Das Konto benötigt außerdem die verknüpfte aktive Berechtigung direkt oder über eine Rolle. Für `network` muss auch die Rolle `com.epicnova.roles.network-administrator` vorliegen. Ein Katalogeintrag allein erlaubt keinen Aufruf. Der zuständige Dienst muss die Freigabe für die konkrete Aktion und Ressource prüfen. Zusätzliche Kontrollen wie die Bestätigung per Authenticator bleiben erforderlich.

Bei eingerichtetem Auth-Profil legt `php artisan auth:permissions --sync` fehlende Definitionen auf dem konfigurierten Auth-Shard an. Der Befehl weist Konten, Rollen und OAuth-Clients keine neuen Rechte zu. Er erhält deaktivierte Einträge und eigene Beschreibungen. Bei einem abweichenden Shard oder einer anderen Verknüpfung zwischen Scope und Berechtigung zuerst die bestehende Zuordnung prüfen.

## Verzeichnis

### Identität · `personal`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Konto-ID lesen | `com.epicnova.oauth.identity.read` | `com.epicnova.permissions.oauth.identity.read` |
| Verifizierte Hauptadresse lesen | `com.epicnova.oauth.identity.email` | `com.epicnova.permissions.oauth.identity.email` |

### Persönliches Profil · `personal`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Ausgewähltes Profil lesen | `com.epicnova.oauth.profile.read` | `com.epicnova.permissions.oauth.profile.read` |
| Ausgewähltes Profil bearbeiten | `com.epicnova.oauth.profile.update` | `com.epicnova.permissions.oauth.profile.update` |

### Konto · `personal`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Kontostatus und Einstellungen lesen | `com.epicnova.oauth.account.read` | `com.epicnova.permissions.oauth.account.read` |
| Kontoeinstellungen ändern | `com.epicnova.oauth.account.preferences` | `com.epicnova.permissions.oauth.account.preferences` |

### Sitzungen · `personal`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Aktive Sitzungen des Kontos anzeigen | `com.epicnova.oauth.session.read` | `com.epicnova.permissions.oauth.session.read` |
| Eine Sitzung des Kontos widerrufen | `com.epicnova.oauth.session.revoke` | `com.epicnova.permissions.oauth.session.revoke` |

### Anwendungen · `personal`, `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Registrierungsdaten lesen | `com.epicnova.oauth.application.read` | `com.epicnova.permissions.oauth.application.read` |
| Anwendung registrieren | `com.epicnova.oauth.application.create` | `com.epicnova.permissions.oauth.application.create` |
| Metadaten bearbeiten | `com.epicnova.oauth.application.update` | `com.epicnova.permissions.oauth.application.update` |
| Zugangsdaten rotieren | `com.epicnova.oauth.application.rotate` | `com.epicnova.permissions.oauth.application.rotate` |
| Registrierung entfernen | `com.epicnova.oauth.application.delete` | `com.epicnova.permissions.oauth.application.delete` |

### Pakete · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Installierte Pakete anzeigen | `com.epicnova.oauth.package.read` | `com.epicnova.permissions.oauth.package.read` |
| Paketdatei herunterladen | `com.epicnova.oauth.package.download` | `com.epicnova.permissions.oauth.package.download` |
| Paketversion veröffentlichen | `com.epicnova.oauth.package.publish` | `com.epicnova.permissions.oauth.package.publish` |
| Paketmetadaten ändern | `com.epicnova.oauth.package.update` | `com.epicnova.permissions.oauth.package.update` |
| Paketversion einem Dienst zuweisen | `com.epicnova.oauth.package.assign` | `com.epicnova.permissions.oauth.package.assign` |
| Paketversion löschen | `com.epicnova.oauth.package.delete` | `com.epicnova.permissions.oauth.package.delete` |

### Registry · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Konfiguration und Repository-Metadaten lesen | `com.epicnova.oauth.registry.read` | `com.epicnova.permissions.oauth.registry.read` |
| Image abrufen | `com.epicnova.oauth.registry.pull` | `com.epicnova.permissions.oauth.registry.pull` |
| Image hochladen | `com.epicnova.oauth.registry.push` | `com.epicnova.permissions.oauth.registry.push` |
| Artefakt löschen | `com.epicnova.oauth.registry.delete` | `com.epicnova.permissions.oauth.registry.delete` |
| Registry konfigurieren | `com.epicnova.oauth.registry.configure` | `com.epicnova.permissions.oauth.registry.configure` |

### Server · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Bestand und Zustand lesen | `com.epicnova.oauth.server.read` | `com.epicnova.permissions.oauth.server.read` |
| Server registrieren | `com.epicnova.oauth.server.create` | `com.epicnova.permissions.oauth.server.create` |
| Serverprofil bearbeiten | `com.epicnova.oauth.server.update` | `com.epicnova.permissions.oauth.server.update` |
| Server neu starten | `com.epicnova.oauth.server.restart` | `com.epicnova.permissions.oauth.server.restart` |
| Serverregistrierung entfernen | `com.epicnova.oauth.server.delete` | `com.epicnova.permissions.oauth.server.delete` |

### Domains · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Zuordnung und Prüfstatus lesen | `com.epicnova.oauth.domain.read` | `com.epicnova.permissions.oauth.domain.read` |
| Domain im Netzwerk registrieren | `com.epicnova.oauth.domain.register` | `com.epicnova.permissions.oauth.domain.register` |
| Kontrolle über die Domain nachweisen | `com.epicnova.oauth.domain.verify` | `com.epicnova.permissions.oauth.domain.verify` |
| Domain aus dem Netzwerk entfernen | `com.epicnova.oauth.domain.remove` | `com.epicnova.permissions.oauth.domain.remove` |

### DNS · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Zonen und Datensätze lesen | `com.epicnova.oauth.dns.read` | `com.epicnova.permissions.oauth.dns.read` |
| Datensatz anlegen | `com.epicnova.oauth.dns.create` | `com.epicnova.permissions.oauth.dns.create` |
| Datensatz ändern | `com.epicnova.oauth.dns.update` | `com.epicnova.permissions.oauth.dns.update` |
| Datensatz löschen | `com.epicnova.oauth.dns.delete` | `com.epicnova.permissions.oauth.dns.delete` |
| Delegation einer Unterzone ändern | `com.epicnova.oauth.dns.delegate` | `com.epicnova.permissions.oauth.dns.delegate` |

### VPN · `personal`, `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Gerätezuordnungen lesen | `com.epicnova.oauth.vpn.read` | `com.epicnova.permissions.oauth.vpn.read` |
| WireGuard-Geräteprofil ausstellen | `com.epicnova.oauth.vpn.issue` | `com.epicnova.permissions.oauth.vpn.issue` |
| WireGuard-Geräteprofil widerrufen | `com.epicnova.oauth.vpn.revoke` | `com.epicnova.permissions.oauth.vpn.revoke` |

### Websites · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Konfiguration und Releasestatus lesen | `com.epicnova.oauth.site.read` | `com.epicnova.permissions.oauth.site.read` |
| Website registrieren | `com.epicnova.oauth.site.create` | `com.epicnova.permissions.oauth.site.create` |
| Einstellungen ändern | `com.epicnova.oauth.site.update` | `com.epicnova.permissions.oauth.site.update` |
| Release bereitstellen | `com.epicnova.oauth.site.deploy` | `com.epicnova.permissions.oauth.site.deploy` |
| Registrierung entfernen | `com.epicnova.oauth.site.delete` | `com.epicnova.permissions.oauth.site.delete` |

### Mail · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Domain- und Postfachmetadaten lesen | `com.epicnova.oauth.mail.read` | `com.epicnova.permissions.oauth.mail.read` |
| Freigegebene Maildomain einrichten | `com.epicnova.oauth.mail.domain` | `com.epicnova.permissions.oauth.mail.domain` |
| Postfach erstellen | `com.epicnova.oauth.mail.create` | `com.epicnova.permissions.oauth.mail.create` |
| Postfachpasswort zurücksetzen | `com.epicnova.oauth.mail.reset` | `com.epicnova.permissions.oauth.mail.reset` |
| Postfach löschen | `com.epicnova.oauth.mail.delete` | `com.epicnova.permissions.oauth.mail.delete` |

### Dienste · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Konfiguration und Laufzeitstatus lesen | `com.epicnova.oauth.service.read` | `com.epicnova.permissions.oauth.service.read` |
| Revision bereitstellen | `com.epicnova.oauth.service.deploy` | `com.epicnova.permissions.oauth.service.deploy` |
| Laufzeiteinstellungen ändern | `com.epicnova.oauth.service.configure` | `com.epicnova.permissions.oauth.service.configure` |
| Dienst neu starten | `com.epicnova.oauth.service.restart` | `com.epicnova.permissions.oauth.service.restart` |
| Anzahl der Replikate ändern | `com.epicnova.oauth.service.scale` | `com.epicnova.permissions.oauth.service.scale` |
| Routing ändern | `com.epicnova.oauth.service.route` | `com.epicnova.permissions.oauth.service.route` |

### Netzwerkverwaltung · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Topologie und Status lesen | `com.epicnova.oauth.network.read` | `com.epicnova.permissions.oauth.network.read` |
| Planentwurf bearbeiten | `com.epicnova.oauth.network.plan` | `com.epicnova.permissions.oauth.network.plan` |
| Netzwerkeinstellungen ändern | `com.epicnova.oauth.network.update` | `com.epicnova.permissions.oauth.network.update` |
| Mitglieder auflisten | `com.epicnova.oauth.network.members` | `com.epicnova.permissions.oauth.network.members` |
| Mitglied einladen | `com.epicnova.oauth.network.invite` | `com.epicnova.permissions.oauth.network.invite` |
| Mitglied entfernen | `com.epicnova.oauth.network.remove-member` | `com.epicnova.permissions.oauth.network.remove-member` |
| Rollenzuordnungen lesen | `com.epicnova.oauth.network.roles` | `com.epicnova.permissions.oauth.network.roles` |
| Netzwerkrolle zuweisen | `com.epicnova.oauth.network.assign-role` | `com.epicnova.permissions.oauth.network.assign-role` |
| Netzwerkrolle entziehen | `com.epicnova.oauth.network.revoke-role` | `com.epicnova.permissions.oauth.network.revoke-role` |
| Prüfprotokoll lesen | `com.epicnova.oauth.network.audit` | `com.epicnova.permissions.oauth.network.audit` |

### Zertifikate · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Öffentliche Zertifikatsdaten lesen | `com.epicnova.oauth.certificate.read` | `com.epicnova.permissions.oauth.certificate.read` |
| Zertifikat ausstellen | `com.epicnova.oauth.certificate.issue` | `com.epicnova.permissions.oauth.certificate.issue` |
| Zertifikat erneuern | `com.epicnova.oauth.certificate.renew` | `com.epicnova.permissions.oauth.certificate.renew` |
| Zertifikat widerrufen | `com.epicnova.oauth.certificate.revoke` | `com.epicnova.permissions.oauth.certificate.revoke` |

### Sicherungen · `network`

| Aktion | OAuth-Scope | Kontoberechtigung |
| --- | --- | --- |
| Bestand und Status lesen | `com.epicnova.oauth.backup.read` | `com.epicnova.permissions.oauth.backup.read` |
| Sicherung erstellen | `com.epicnova.oauth.backup.create` | `com.epicnova.permissions.oauth.backup.create` |
| Sicherung wiederherstellen | `com.epicnova.oauth.backup.restore` | `com.epicnova.permissions.oauth.backup.restore` |
