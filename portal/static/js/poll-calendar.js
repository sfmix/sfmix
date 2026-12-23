// Shows a person's own Google Calendar busy times on the tour poll (design doc 022).
// Everything stays in this tab: the access token and the busy times are never sent
// to the portal or stored, and the access is given back to Google straight after use.
(() => {
  const box = document.getElementById('poll-google'), button = box.querySelector('button'), note = box.querySelector('span');
  const cells = [...document.querySelectorAll('[data-from]')].map(c => ({c, from: +c.dataset.from, to: +c.dataset.to}));
  const SCOPE = 'https://www.googleapis.com/auth/calendar.freebusy', SPAN = 50 * 864e5;  // Google limits one question's length
  let client, busyNow = false;
  const say = (text, again) => { note.textContent = text; busyNow = false; button.disabled = false; if (again) button.textContent = again; };

  // Google's script must come from Google, so it is loaded only once someone asks for it.
  const library = () => new Promise((ok, fail) => {
    if (window.google?.accounts?.oauth2) return ok();
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client';
    s.onload = ok;
    s.onerror = () => { s.remove(); fail(new Error('Google could not be reached.')); };
    document.head.append(s);
  });

  async function read(token) {
    const busy = [], end = Math.max(...cells.map(x => x.to));
    for (let t = Math.min(...cells.map(x => x.from)); t < end; t += SPAN) {
      if (!cells.some(x => x.to > t && x.from < t + SPAN)) continue;
      const r = await fetch('https://www.googleapis.com/calendar/v3/freeBusy', {
        method: 'POST', headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
        body: JSON.stringify({timeMin: new Date(t).toISOString(), timeMax: new Date(Math.min(t + SPAN, end)).toISOString(),
                              items: [{id: 'primary'}]})});
      const primary = r.ok && (await r.json()).calendars?.primary;
      if (!primary || primary.errors) throw new Error('Google did not give the busy times.');
      busy.push(...primary.busy.map(b => [Date.parse(b.start), Date.parse(b.end)]));
    }
    return busy.sort((a, b) => a[0] - b[0]);
  }

  function show(busy) {
    let marked = 0;
    for (const {c, from, to} of cells) {
      let ms = 0, at = from;
      for (const [a, b] of busy) {
        const start = Math.max(a, at), stop = Math.min(b, to);
        if (stop > start) { ms += stop - start; at = stop; }
      }
      const hours = Math.round(ms / 9e5) / 4;
      c.dataset.busy = hours ? 'You are busy for ' + hours + ' h. ' : '';
      c.querySelector('.poll-busy').textContent = hours ? (ms >= to - from ? 'Busy' : 'Busy ' + hours + ' h') : '';
      c.dispatchEvent(new Event('busy'));
      if (hours) marked++;
    }
    say(marked ? 'Busy times from your main calendar are marked. Nothing is filled in for you.'
               : 'Your main calendar is free at all of these times.', 'Check again');
  }

  async function got(answer) {
    if (answer.error || !google.accounts.oauth2.hasGrantedAllScopes(answer, SCOPE)) return say('Not connected.');
    try { show(await read(answer.access_token)); } catch (e) { say(e.message); }
    finally { google.accounts.oauth2.revoke(answer.access_token, () => {}); }
  }

  button.addEventListener('click', async () => {
    if (busyNow) return;
    busyNow = true; button.disabled = true; note.textContent = 'Asking Google…';
    try {
      await library();
      client ??= google.accounts.oauth2.initTokenClient({
        client_id: box.dataset.client, scope: SCOPE, callback: got,
        error_callback: e => say(e.type === 'popup_failed_to_open' ? 'Your browser blocked the Google window. Try once more.' : 'Not connected.')});
      client.requestAccessToken();
    } catch (e) { say(e.message); }
  });
})();
