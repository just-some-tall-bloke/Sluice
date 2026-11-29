/* ES5 for older TV browsers. No automatic writes, file APIs, remote queue or eval. */
(function () {
  'use strict';
  var app = window.SLUICE_TV_APP;
  var icon = document.createElement('a');
  icon.href = app.icon_url || 'icon.png';
  var busy = false;
  function el(id) { return document.getElementById(id); }
  function available() { return typeof window.Hisense_installApp === 'function'; }
  function check() {
    el('capability').textContent = available()
      ? 'TV install API detected. Firmware permission and installation are still unverified.'
      : 'TV install API unavailable here. Open app still works as a normal web link. Installation may require a supported TV browser context; this firmware may block it.';
    el('install').disabled = busy || !available();
  }
  el('name').textContent = app.name;
  el('kind').textContent = app.kind === 'hosted' ? 'Hosted TV app launcher' : 'Website / PWA shortcut';
  el('url').textContent = app.url;
  el('notes').textContent = app.notes;
  el('identifier').textContent = 'Custom launcher ID: ' + app.id;
  el('open').href = app.url;
  el('check').onclick = check;
  el('install').onclick = function () {
    if (busy || !available()) { check(); return; }
    if (!window.confirm('Install or update the Sluice launcher "' + app.name + '" on this TV?\n' + app.url + '\nID: ' + app.id)) { return; }
    busy = true;
    check();
    function installOnTV() {
    el('result').textContent = 'Installation requested. Waiting for the TV callback; do not repeat the request.';
    var completed = false;
    var timer = window.setTimeout(function () {
      if (!completed) {
        el('result').textContent = 'No TV callback after 20 seconds. Outcome unknown. Check the TV app menu before trying again or closing this page.';
      }
    }, 20000);
    try {
      window.Hisense_installApp(app.id, app.name, icon.href, icon.href, icon.href,
        app.url, 'custom', function (code) {
          completed = true;
          window.clearTimeout(timer);
          el('result').textContent = code === 0
            ? 'TV reported installation success (code 0). Verify the launcher in the TV app menu and test playback.'
            : 'TV returned code ' + String(code) + '. Installation is not confirmed. Check the TV app menu.';
          // Keep disabled: an ambiguous result must not trigger an immediate retry.
        });
    } catch (error) {
      completed = true;
      window.clearTimeout(timer);
      el('result').textContent = 'TV rejected the request: ' + String(error) + '. Check the app menu before retrying.';
    }
    }
    if (window.SLUICE_TV_SESSION) {
      el('result').textContent = 'Confirming that the hosting session is still active...';
      var finished = false;
      function stopped() {
        if (finished) { return; }
        finished = true;
        el('result').textContent = 'Hosting session stopped, expired or unreachable. No installation was requested. Start a new session and reopen its page.';
      }
      try {
        var probe = new window.XMLHttpRequest();
        probe.open('GET', 'ready', true);
        probe.timeout = 5000;
        probe.onreadystatechange = function () {
          if (probe.readyState !== 4 || finished) { return; }
          try {
            if (probe.status === 200 && JSON.parse(probe.responseText).ready === true) {
              finished = true;
              installOnTV();
              return;
            }
          } catch (error) { /* Invalid response is a closed session. */ }
          stopped();
        };
        probe.onerror = stopped;
        probe.ontimeout = stopped;
        probe.send(null);
      } catch (error) { stopped(); }
    } else {
      installOnTV();
    }
  };
  check();
  // Direction-pad navigation for browsers that do not supply spatial focus.
  document.onkeydown = function (event) {
    event = event || window.event;
    var code = event.keyCode;
    if (code < 37 || code > 40) { return; }
    var buttons = [el('open'), el('install'), el('check')];
    var active = -1;
    var i;
    for (i = 0; i < buttons.length; i += 1) {
      if (buttons[i] === document.activeElement) { active = i; }
    }
    var step = code === 37 || code === 38 ? -1 : 1;
    for (i = 0; i < buttons.length; i += 1) {
      active = (active + step + buttons.length) % buttons.length;
      if (!buttons[active].disabled) { buttons[active].focus(); break; }
    }
    if (event.preventDefault) { event.preventDefault(); }
    event.returnValue = false;
  };
  el('open').focus();
}());
