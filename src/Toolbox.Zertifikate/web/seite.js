import { announce, api } from './_toolbox/v1/sdk.js';
import { el, message } from './kit/kit.js';
import { sentences, showCheck, showSentences, showVersions } from './ergebnis.js';
import { t, translatePage } from './texte.js';

translatePage();

const [form, address, other, ip, place] = ['pruefen', 'address', 'andere', 'ip', 'ergebnis'].map(id => document.getElementById(id));

// Die laufende Prüfung samt ihren Versionen. Eine neue bricht sie ab.
let current = new AbortController();

form.addEventListener('submit', event => {
    event.preventDefault();
    // Zugeklappt sieht niemand mehr, dass dort noch etwas steht.
    check({ address: address.value, ip: other.open ? ip.value : null });
});

async function check(request) {
    current.abort();
    const mine = current = new AbortController();
    place.replaceChildren(el('p', { class: 'kit-note' }, t('Checking …')));
    const result = await ask('check', request, mine, place);
    if (!result)
        return;
    announce(sentences(result).map(({ text }) => text).join(' '));
    if (result.status === 'unreachable')
        place.replaceChildren(showSentences(result));
    else
        // Mit der Adresse von eben: So antwortet derselbe Server, auch wenn es zu dem Namen mehrere gibt oder oben schon etwas anderes steht.
        place.replaceChildren(showCheck(result, versions({ address: request.address, ip: result.ip }, mine)));
}

/** Der Teil mit den TLS-Versionen. Er fragt erst auf Knopfdruck. */
function versions(request, mine) {
    const list = el('div', { class: 'versionen' });
    const button = el('button', { type: 'button', class: 'kit-button', onclick: load }, t('Check versions'));
    return el('div', null, button, list);

    async function load() {
        // Nicht "disabled", sonst verlöre er den Fokus.
        if (button.getAttribute('aria-disabled'))
            return;
        button.setAttribute('aria-disabled', 'true');
        list.replaceChildren(el('p', { class: 'kit-note' }, t('Checking, this can take up to 20 seconds …')));
        const result = await ask('versions', request, mine, list);
        button.removeAttribute('aria-disabled');
        if (!result)
            return;
        list.replaceChildren(showVersions(result));
        announce(list.innerText);
    }
}

/** Die Antwort, oder null: Dann steht der Fehler schon da, oder es läuft längst eine neue Prüfung. */
async function ask(path, request, mine, target) {
    try {
        const result = await (await api.post(path, request, { signal: mine.signal })).json();
        return mine === current ? result : null;
    } catch (error) {
        if (mine === current)
            target.replaceChildren(message(error.detail ?? t('That did not work.'), { error: true }));
        return null;
    }
}
