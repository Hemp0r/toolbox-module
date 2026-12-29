// Im Code und in index.html steht Englisch, hier die Übersetzung. Was fehlt, erscheint auf Englisch.
import { language } from './_toolbox/v1/sdk.js';

const GERMAN = {
    'Address': 'Adresse',
    'Addresses': 'Adressen',
    'cannot be determined': 'nicht feststellbar',
    'Certificates': 'Zertifikate',
    'Chain': 'Kette',
    'Check': 'Prüfen',
    'Check versions': 'Versionen prüfen',
    'Checking …': 'Prüft …',
    'Checking, this can take up to 20 seconds …': 'Prüft, das kann bis zu 20 Sekunden dauern …',
    'Cipher suite': 'Verschlüsselung',
    'Connect to a different IP address': 'Mit anderer IP-Adresse verbinden',
    'Connection': 'Verbindung',
    'Copy PEM': 'PEM kopieren',
    'Expired since {0}.': 'Abgelaufen seit dem {0}.',
    'Expires in 1 day.': 'Läuft in 1 Tag ab.',
    'Expires in less than a day.': 'Läuft in weniger als einem Tag ab.',
    'Expires in {0} days.': 'Läuft in {0} Tagen ab.',
    'IP address': 'IP-Adresse',
    'Issuer': 'Aussteller',
    'Key': 'Schlüssel',
    'nas.example.com': 'nas.example.com',
    'Not valid before {0}.': 'Erst ab dem {0} gültig.',
    'Not valid for {0}, but for: {1}': 'Gilt nicht für {0}, sondern für: {1}',
    'Not valid for {0}. The certificate contains no names.': 'Gilt nicht für {0}. Im Zertifikat stehen keine Namen.',
    'not offered': 'nicht angeboten',
    'offered': 'angeboten',
    'offered, outdated': 'angeboten, veraltet',
    'Revocation is not checked. CA lists from {0}.': 'Der Widerruf wird nicht geprüft. CA-Listen vom {0}.',
    'Self-signed. Browsers warn about it.': 'Selbstsigniert. Browser warnen davor.',
    'Serial number': 'Seriennummer',
    'SHA-1 fingerprint': 'SHA-1-Fingerabdruck',
    'SHA-256 fingerprint': 'SHA-256-Fingerabdruck',
    'Signature': 'Signatur',
    'Technical details': 'Technische Details',
    'That did not work.': 'Das hat nicht geklappt.',
    'The chain is invalid: {0}': 'Die Kette ist ungültig: {0}',
    'The module still asks for the name above. That way you can compare two servers with the same name.': 'Das Modul fragt weiter nach dem Namen oben. So vergleichst du zwei Server mit demselben Namen.',
    'The name was not found.': 'Der Name wurde nicht gefunden.',
    'The server does not answer.': 'Der Server antwortet nicht.',
    'The server does not send the intermediate certificate “{0}”. Some devices reject it for that.': 'Der Server schickt das Zwischenzertifikat „{0}“ nicht mit. Manche Geräte lehnen ihn deshalb ab.',
    'The server only speaks outdated TLS versions.': 'Der Server spricht nur veraltete TLS-Versionen.',
    'The server refuses the connection. Is the port right?': 'Der Server lehnt die Verbindung ab. Stimmt der Port?',
    'The TLS connection could not be set up.': 'Der TLS-Aufbau ist gescheitert.',
    'There is no TLS on that port. Is the port right?': 'Dort antwortet kein TLS. Stimmt der Port?',
    'TLS versions': 'TLS-Versionen',
    'Unknown issuer.': 'Aussteller unbekannt.',
    'Unknown issuer. Maybe an intermediate certificate is missing.': 'Aussteller unbekannt. Vielleicht fehlt ein Zwischenzertifikat.',
    'Usage': 'Verwendung',
    'Valid for': 'Gilt für',
    'Valid, 1 day left.': 'Gültig, noch 1 Tag.',
    'Valid, {0} days left.': 'Gültig, noch {0} Tage.',
    'Validity': 'Laufzeit',
    '{0} to {1}': '{0} bis {1}',
};

/** Für {0} usw. stehen danach die Werte. */
export function t(english, ...values) {
    const text = language === 'de' ? GERMAN[english] ?? english : english;
    return text.replace(/\{(\d+)\}/g, (_, index) => values[index]);
}

/** Übersetzt, was in index.html steht, und zeigt die Seite erst dann. */
export function translatePage() {
    document.documentElement.lang = language;
    for (const element of document.querySelectorAll('[data-t]'))
        element.textContent = t(element.textContent);
    for (const element of document.querySelectorAll('[placeholder]'))
        element.placeholder = t(element.placeholder);
    document.body.hidden = false;
}
