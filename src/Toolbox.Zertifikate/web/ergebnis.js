// Macht aus den Kennungen der API Sätze und Tabellen. Dieselben Kennungen bekommen auch KI-Agenten.
import { language } from './_toolbox/v1/sdk.js';
import { copyButton, el } from './kit/kit.js';
import { t } from './texte.js';

const SENTENCES = {
    expired: ({ notAfter }) => t('Expired since {0}.', date(notAfter)),
    not_yet_valid: ({ notBefore }) => t('Not valid before {0}.', date(notBefore)),
    name_mismatch: ({ host, names }) => names.length > 0
        ? t('Not valid for {0}, but for: {1}', host, names.join(', ')) : t('Not valid for {0}. The certificate contains no names.', host),
    chain_invalid: ({ chainError }) => t('The chain is invalid: {0}', chainError),
    self_signed: () => t('Self-signed. Browsers warn about it.'),
    unknown_issuer: ({ sent }) => sent.length === 1 ? t('Unknown issuer. Maybe an intermediate certificate is missing.') : t('Unknown issuer.'),
    intermediate_missing: ({ missingIntermediate }) =>
        t('The server does not send the intermediate certificate “{0}”. Some devices reject it for that.', missingIntermediate),
    old_tls_only: () => t('The server only speaks outdated TLS versions.'),
    expires_soon: ({ daysLeft }) => daysLeft === 0 ? t('Expires in less than a day.')
        : daysLeft === 1 ? t('Expires in 1 day.') : t('Expires in {0} days.', daysLeft),
    dns_failed: () => t('The name was not found.'),
    refused: () => t('The server refuses the connection. Is the port right?'),
    timeout: () => t('The server does not answer.'),
    no_tls: () => t('There is no TLS on that port. Is the port right?'),
    handshake_failed: () => t('The TLS connection could not be set up.'),
    // Das steht schon bei den Versionen selbst.
    old_tls_offered: () => null,
};

// Diese Kennungen sind Fehler, auch wenn daneben nur Warnungen stehen.
const ERRORS = ['expired', 'not_yet_valid', 'name_mismatch', 'chain_invalid'];

const SIGNS = { ok: '✓', warning: '⚠', error: '✕' };

/** Was der Nutzer wissen muss, das Schwerste zuerst: [{ text, level }]. Kennungen, die diese Seite nicht kennt, erscheinen, wie sie sind. */
export function sentences(result) {
    const { status, problems, daysLeft } = result;
    if (status === 'ok' && problems.length === 0 && daysLeft !== undefined)
        return [{ text: daysLeft === 1 ? t('Valid, 1 day left.') : t('Valid, {0} days left.', daysLeft), level: 'ok' }];
    return problems.map(code => ({
        text: Object.hasOwn(SENTENCES, code) ? SENTENCES[code](result) : code,
        level: status === 'unreachable' || ERRORS.includes(code) ? 'error' : 'warning',
    })).filter(({ text }) => text !== null);
}

export function showSentences(result) {
    return el('ul', { class: 'urteil' }, sentences(result).map(({ text, level }) =>
        el('li', { class: level }, el('span', { class: 'zeichen', 'aria-hidden': 'true' }, SIGNS[level]), el('span', null, text))));
}

/** Das Ergebnis einer Prüfung. "versions" ist der Teil, der nach den Versionen fragt. */
export function showCheck(result, versions) {
    const { host, port, ip, addresses, names, notBefore, notAfter, issuer, chain, tls, cipher, sent, caListDate } = result;
    return el('section', null,
        el('h2', null, withPort(host, port)),
        showSentences(result),
        table([
            [t('Valid for'), names.length > 0 ? names.join(', ') : '–'],
            [t('Validity'), t('{0} to {1}', date(notBefore), date(notAfter))],
            [t('Issuer'), issuer],
            [t('Chain'), chain.join(' → ')],
            [t('Connection'), `TLS ${tls}, ${withPort(ip, port)}`],
            [t('TLS versions'), versions],
        ]),
        el('details', null,
            el('summary', null, t('Technical details')),
            table([[t('Cipher suite'), cipher], [t('Addresses'), addresses.join(', ')]]),
            sent.map(showCertificate)),
        el('p', { class: 'kit-note' }, t('Revocation is not checked. CA lists from {0}.', day(caListDate))));
}

export function showVersions({ status, problems, versions, ...rest }) {
    return el('div', null,
        showSentences({ status, problems, versions, ...rest }),
        el('ul', { class: 'liste' }, versions.map(({ version, offered }) => {
            const old = offered === 'offered' && ['1.0', '1.1'].includes(version);
            return el('li', { class: old ? 'warning' : null }, el('span', null, `TLS ${version}`), ' ',
                // Alles, was diese Seite nicht kennt, steht auch nicht fest.
                el('span', null, old ? t('offered, outdated') : offered === 'offered' ? t('offered')
                    : offered === 'not_offered' ? t('not offered') : t('cannot be determined')),
                old && el('span', { class: 'zeichen', 'aria-hidden': 'true' }, SIGNS.warning));
        })));
}

function showCertificate(certificate, index) {
    const id = `zertifikat-${index}`;
    return el('section', { class: 'zertifikat' },
        el('h3', { id }, certificate.subject),
        table([
            [t('Issuer'), certificate.issuer],
            [t('Validity'), t('{0} to {1}', date(certificate.notBefore), date(certificate.notAfter))],
            [t('Key'), certificate.key],
            [t('Signature'), certificate.signature],
            [t('Usage'), certificate.usages.join(', ') || '–'],
            [t('Serial number'), certificate.serialNumber],
            [t('SHA-256 fingerprint'), certificate.sha256],
            [t('SHA-1 fingerprint'), certificate.sha1],
        ]),
        copyButton(() => certificate.pem, { label: t('Copy PEM'), describedBy: id }));
}

const table = rows => el('dl', null, rows.map(([name, value]) => el('div', null, el('dt', null, name), el('dd', null, value))));

const withPort = (host, port) => `${host.includes(':') ? `[${host}]` : host}:${port}`;

const date = time => new Intl.DateTimeFormat(language, { dateStyle: 'medium' }).format(new Date(time));

// Ein Tag ohne Uhrzeit. In der Zeitzone des Nutzers könnte es der davor sein.
const day = text => new Intl.DateTimeFormat(language, { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(text));
