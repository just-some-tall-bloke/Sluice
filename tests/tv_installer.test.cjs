'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('sluice/tv_installer/installer.js', 'utf8');
function setup(api, confirm = true, onlineStatus = null) {
  const elements = {};
  const calls = [];
  let timer;
  const context = {
    document: {getElementById: id => elements[id] ||= {focus() {context.document.activeElement = this;}}, createElement: () => ({})},
    confirm: () => confirm,
    setTimeout: callback => {timer = callback; return 1;}, clearTimeout: () => {},
    SLUICE_TV_APP: {id:'sl-'+'a'.repeat(24), name:'Synthetic', kind:'hosted', url:'https://example.com/tv', icon_url:'', notes:'<script>data</script>'}
  };
  if (api) context.Hisense_installApp = (...args) => {calls.push(args); return api(...args);};
  if (onlineStatus !== null) {
    context.SLUICE_TV_SESSION = true;
    context.XMLHttpRequest = function () {
      this.open = () => {};
      this.send = () => {
        this.status = onlineStatus;
        this.readyState = 4;
        this.responseText = '{"ready":true}';
        this.onreadystatechange();
      };
    };
  }
  context.window = context;
  vm.runInNewContext(source, context);
  return {elements, calls, document:context.document, expire: () => timer()};
}
let test = setup();
assert.equal(test.elements.install.disabled, true);
test.elements.install.onclick();
assert.equal(test.calls.length, 0);
assert.equal(test.elements.open.href, 'https://example.com/tv');
test.document.onkeydown({keyCode:39, preventDefault() {}});
assert.equal(test.document.activeElement, test.elements.check, 'skip disabled install with TV direction pad');
assert.equal(test.elements.notes.textContent, '<script>data</script>');
test = setup(() => {}, false);
test.elements.install.onclick();
assert.equal(test.calls.length, 0);
test = setup(() => {});
assert.equal(test.calls.length, 0, 'loading and checking must not install');
test.elements.check.onclick();
assert.equal(test.calls.length, 0);
test.elements.install.onclick();
assert.equal(test.calls.length, 1);
assert.equal(test.calls[0][0], 'sl-'+'a'.repeat(24));
assert.equal(test.calls[0][2], 'icon.png');
assert.equal(test.calls[0][5], 'https://example.com/tv');
assert.equal(test.calls[0][6], 'custom');
test.elements.install.onclick();
assert.equal(test.calls.length, 1, 'prevent duplicate in-flight writes');
test.expire();
assert.match(test.elements.result.textContent, /Outcome unknown/);
test.calls[0][7](0);
assert.match(test.elements.result.textContent, /TV reported installation success/);
assert.equal(test.elements.install.disabled, true);
test = setup((...args) => args[7](7));
test.elements.install.onclick();
assert.match(test.elements.result.textContent, /not confirmed/);
test = setup(() => {throw Error('blocked');});
test.elements.install.onclick();
assert.match(test.elements.result.textContent, /TV rejected/);
assert.equal(test.elements.install.disabled, true);
test = setup(() => {}, true, 404);
test.elements.install.onclick();
assert.equal(test.calls.length, 0, 'stopped or expired hosted page must not install');
assert.match(test.elements.result.textContent, /No installation was requested/);
test = setup(() => {}, true, 200);
test.elements.install.onclick();
assert.equal(test.calls.length, 1, 'active hosted page may make one confirmed install request');
console.log('TV installer checks passed: no automatic writes, API absence, cancellation, install, timeout, duplicate prevention, failure and callback reporting.');
