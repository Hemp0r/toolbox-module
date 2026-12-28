import { api, language } from './_toolbox/v1/sdk.js';
import { el, message } from './kit/kit.js';

document.documentElement.lang = language;
const greeting = document.getElementById('gruss');

try {
    greeting.replaceChildren(el('p', null, await (await api.get('')).text()));
} catch (error) {
    greeting.replaceChildren(message(error.detail, { error: true }));
}
