# WP Audit Reader – návod pro správce webu

Plugin dává AI nástroji **pouze čtecí** přístup k informacím o webu (verze, pluginy, integrita souborů, obsah, uživatelé, nastavení). Nic na webu nemění a neukazuje hesla. Přístup jde kdykoli zrušit.

## Co potřebujete

- WordPress 6.9 nebo novější, přístup do administrace jako Administrátor
- plugin **MCP Adapter** (ZIP z https://github.com/WordPress/mcp-adapter/releases)
- ZIP **wp-audit-reader-X.Y.Z.zip** z GitHub Release (dostanete od Petra) a soubor `.zip.sha256`

## Instalace (5 minut)

1. Pluginy → Přidat nový → Nahrát plugin → vyberte ZIP **MCP Adapter** → Aktivovat.
2. Totéž se ZIPem **WP Audit Reader**. Před nahráním můžete ověřit kontrolní součet souboru: `shasum -a 256 wp-audit-reader-X.Y.Z.zip` musí souhlasit s obsahem `.zip.sha256`.
3. Nástroje → **Audit Reader** → tlačítko **Zapnout přístup**. (Ve výchozím stavu je vypnuto.)

## Účet pro audit

1. Uživatelé → Přidat nového. Uživatelské jméno např. `audit-agent`, e-mail libovolný (nebude se používat), **role: Audit Reader**, heslo vygenerujte dlouhé náhodné (nikdo si ho nebude pamatovat, k přihlášení se nehodí).
2. Otevřete účet (Uživatelé → audit-agent) → dole **Hesla aplikací** → název `audit-reader` → **Přidat nové heslo aplikace**.
3. Zobrazené heslo se ukáže **jen jednou**. Zkopírujte ho.

Pomocí WP-CLI totéž:

```bash
wp user create audit-agent audit-agent@example.invalid --role=audit_reader --user_pass="$(openssl rand -base64 32)"
wp user application-password create audit-agent audit-reader --porcelain
```

## Předání hesla

Pošlete uživatelské jméno a heslo aplikace Petrovi přes správce hesel nebo zašifrovaný kanál, **ne e-mailem ani chatem v čitelné podobě**. Heslo se nikam neukládá do dokumentů ani repozitářů.

## Zrušení přístupu (kdykoli)

- **Hned:** Nástroje → Audit Reader → **Vypnout přístup**.
- Uživatelé → audit-agent → Hesla aplikací → **Zrušit** (jedním kliknutím).
- Nebo plugin deaktivujte či smažte (smaže i své nastavení, protokol a roli).

## Co plugin vidí a co ne

Vidí verze, seznam pluginů a motivů, kontrolní součty souborů, podezřelé vzory v kódu (jen cesta a číslo řádku), odkazy a vložené prvky v obsahu, seznam uživatelů a rolí. **Nikdy** nevidí ani nevrací hesla, otisky hesel, klíče, obsah `wp-config.php` ani kód souborů. Posledních 200 dotazů vidíte na stránce Nástroje → Audit Reader.

## Když něco nesedí

Napište Petrovi. Nepokoušejte se plugin „opravovat" úpravou souborů – kontrolní součet pluginu pak nebude sedět a výsledky se budou považovat za nedůvěryhodné.
