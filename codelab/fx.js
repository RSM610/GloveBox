/* fx.js - Glovebox codelab: tape-deck layer over the claat page.
 * - boot screen, REC/timecode display, scanlines and grain, a glitch between steps
 * - code blocks type themselves in (a cover slides off; the code itself is never changed)
 * - EXPLAIN panels say what each command line does; COPY puts in your own paths
 * - real-output players and a full replay of the saved demo run, read from
 *   replay/ (copied from evidence/ by codelab/export.sh)
 * Loaded after Google's codelab-elements by codelab/export.sh.
 * SPDX-License-Identifier: Apache-2.0
 */
(function () {
  'use strict';

  var RM = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  function $(s, r) { return (r || document).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }
  function esc(t) { return String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
  var store = {
    get: function (k, d) { try { var v = localStorage.getItem('gbfx:' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
    set: function (k, v) { try { localStorage.setItem('gbfx:' + k, JSON.stringify(v)); } catch (e) {} }
  };

  /* ------------------------------------------------------------ sound */
  var AC = null, snd = store.get('snd', false);
  function ac() { if (!AC) { try { AC = new (window.AudioContext || window.webkitAudioContext)(); } catch (e) { AC = null; } } return AC; }
  function tick(g) {
    if (!snd || !ac()) return;
    var n = AC.createBuffer(1, Math.floor(AC.sampleRate * 0.012), AC.sampleRate), d = n.getChannelData(0);
    for (var i = 0; i < d.length; i++) d[i] = (Math.random() * 2 - 1) * Math.exp(-i / (AC.sampleRate * 0.0016));
    var s = AC.createBufferSource(), f = AC.createBiquadFilter(), v = AC.createGain();
    f.type = 'bandpass'; f.frequency.value = 2400 + Math.random() * 2000; v.gain.value = g || 0.15;
    s.buffer = n; s.connect(f); f.connect(v); v.connect(AC.destination); s.start();
  }
  function blip(fr, g) {
    if (!snd || !ac()) return;
    var o = AC.createOscillator(), v = AC.createGain(), t = AC.currentTime;
    o.type = 'square'; o.frequency.value = fr; v.gain.setValueAtTime(g || 0.04, t); v.gain.exponentialRampToValueAtTime(0.0001, t + 0.12);
    o.connect(v); v.connect(AC.destination); o.start(); o.stop(t + 0.13);
  }

  /* ------------------------------------------------------------ what each command does */
  function N(re, html) { return { re: re, html: html }; }
  var MKQ = [
    [/^--type=qemu$/, 'an image for QEMU'], [/^--arch=x86_64$/, 'for x86_64'],
    [/^--slm=yes$/, 'services started by SLM, as <code>apply.sh</code> set them up'],
    [/^--pathtrust=yes$/, 'pathtrust: only trusted binaries may run'],
    [/^--secure-data=nosuid$/, '<code>/data</code> mounted <code>nosuid</code> (the release image uses <code>noexec</code>)'],
    [/^--secure-data=noexec$/, '<code>/data</code> mounted <code>noexec</code>: nothing written there can run'],
    [/^--secpol=secure$/, 'the security policy is enforced'], [/^--policy=/, 'the policy file to enforce'],
    [/^--ssh-ident=/, 'the public key for root login over ssh'], [/^--data-size=/, 'the size of the data partition'],
    [/^--ram=/, 'the guest\'s memory'], [/^--clean$/, 'a clean rebuild'], [/^--noprompt$/, 'build without stopping to ask']
  ];
  function mkqNote(cmd) {
    var items = [];
    cmd.split(/\s+/).forEach(function (a) { MKQ.forEach(function (m) { if (m[0].test(a)) items.push('<code>' + esc(a.replace(/=\$PWD\/.*/, '=…')) + '</code> ' + m[1]); }); });
    var head = /--secpol=secure/.test(cmd)
      ? 'Builds the Glovebox image (under a minute):'
      : 'Builds a plain QNX image, without the Glovebox options: no security policy, no pathtrust, no Glovebox services.';
    return head + '<ul>' + items.map(function (i) { return '<li>' + i + '</li>'; }).join('') + '</ul>';
  }
  var QEMU = 'Boots the guest in the background:<ul>' +
    '<li><code>-smp 2 -m 2G</code> 2 CPUs and 2 GB of RAM; <code>--enable-kvm --cpu host</code> hardware virtualisation</li>' +
    '<li>three IDE disks: the system disk, then <code>$DISK1</code> and <code>$DISK2</code>, which the guest sees as <code>/dev/hd1</code> and <code>/dev/hd2</code></li>' +
    '<li><code>hostfwd=tcp:127.0.0.1:2222-:22</code> port 2222 on this machine only goes to the guest\'s ssh</li>' +
    '<li><code>-kernel output/ifs.bin</code> boots the image\'s IFS; the guest console goes to <code>output/qemu.out</code></li>' +
    '<li><code>virtio-rng</code> gives the guest random numbers from the host\'s <code>/dev/urandom</code></li>' +
    '<li><code>-daemonize -display none</code> no window; the PID goes to <code>output/qemu.pid</code></li></ul>';
  var NOTES = [
    N(/^git clone /, 'Downloads the Glovebox source into a new <code>GloveBox/</code> folder.'),
    N(/^cd GloveBox$/, 'Moves into the repository. The <code>make</code> commands run from here.'),
    N(/^make -f host\.mk test$/, 'Builds everything for Linux and runs every unit-test suite. Warnings are errors, so a warning stops the build. Each suite ends with a <code>PASS</code> line.'),
    N(/^make -f host\.mk tools$/, 'Builds the three host tools into <code>build/host-cc-none/host/</code>: <b>gbverify</b> checks an audit log, <b>gbcarve</b> searches a disk image for data, <b>gbconsole</b> draws a log as a dashboard.'),
    N(/SANITIZE=address,undefined/, 'Rebuilds with clang and runs the same tests under AddressSanitizer and UndefinedBehaviorSanitizer, which stop on memory errors and undefined behaviour.'),
    N(/^sh tests\/trace\.sh$/, 'Traceability: every required test ID has a test, and that test passes.'),
    N(/^make -f host\.mk coverage$/, 'Measures line coverage of the tests. The gate is 80%.'),
    N(/^FP=/, 'The fingerprint of the car\'s audit key, as the car reported it. gbverify accepts only a log signed with this key.'),
    N(/gbverify -f \$FP evidence\/demo-run\/audit\.log/, 'Checks every record\'s signature and the chain that links each record to the one before it. Prints <code>OK</code> and the record count.'),
    N(/^cp evidence\/demo-run\/audit\.log changed\.log$/, 'Works on a copy, so the saved evidence stays untouched.'),
    N(/^printf 'X' \| dd /, 'Writes one <code>X</code> over the byte at offset 40,000 of the copy. <code>conv=notrunc</code> keeps the rest of the file: a one-byte tamper.'),
    N(/gbverify -f \$FP changed\.log/, 'Checks the tampered copy. It fails, names the first record that no longer verifies, and exits with status 1.'),
    N(/^rm changed\.log$/, 'Deletes the tampered copy.'),
    N(/gbconsole -f \$FP /, 'Opens the dashboard on the verified log: vaults, monitor, timeline and alerts. Needs a terminal of at least 120×35. <code>a</code> shows every record, <code>q</code> quits.'),
    N(/^source .*qnxsdp-env\.sh$/, 'Loads the SDP\'s environment into this shell: the paths to <code>qcc</code>, <code>mkqnximage</code> and the QNX target files. Do it in every new terminal.'),
    N(/^#!\/bin\/sh$/, 'Runs the script with the POSIX shell.'),
    N(/^cd "\$\(dirname "\$0"\)" \|\| exit 1$/, 'Moves into the script\'s own folder, so its relative paths work wherever you start it from.'),
    N(/^DISK1=/, 'The guest\'s two extra disks. Glovebox guest: the vaults and the raw keystore. Plain guest: <code>enc.img</code> and <code>plain.img</code>.'),
    N(/^rm -f output\/qemu\.out$/, 'Clears the previous boot\'s console log.'),
    N(/^qemu-system-x86_64 /, QEMU),
    N(/^for i in \$\(seq 1 40\)/, 'Tries ssh every 2 seconds, up to 40 times, and prints <code>VM up</code> as soon as the guest answers.'),
    N(/^echo "VM did not come up"/, 'No answer after about 80 seconds: the script stops with an error.'),
    N(/^exec ssh /, 'Logs in to the guest as root with this folder\'s key, on <code>127.0.0.1:2222</code>. Host-key checks are off because the guest is rebuilt often and only this machine can reach it.'),
    N(/^cd \S*\/GloveBox$/, 'Back to the repository.'),
    N(/^for s in auditd vaultd keyd canaryd sentryd gbmaint;/, 'Cross-compiles each Glovebox service for QNX x86_64 with the SDP\'s compiler:<ul><li><b>auditd</b> keeps the signed audit log</li><li><b>vaultd</b> serves the encrypted vaults</li><li><b>keyd</b> holds the drivers\' keys</li><li><b>canaryd</b> sends the heartbeat the monitor must see</li><li><b>sentryd</b> is the monitor</li><li><b>gbmaint</b> runs the boot-time erase</li></ul>'),
    N(/^make -f apps\/apps\.mk ARCH=x86_64$/, 'Builds the demo\'s programs: <code>gbctl</code> (the UI\'s commands), <code>navapp</code> and <code>phonesync</code> (apps that hold driver data), and the attack apps <code>malapp</code>, <code>flooder</code>, <code>crasher</code>, <code>tracegrab</code> and <code>spoofprobe</code>.'),
    N(/DEBUG_EXPORT=1/, 'A test build of keyd that also writes its keys to a list, so gbcarve can show them on the keystore disk before a handover and prove they are gone after it. <code>apply.sh release</code> refuses this build.'),
    N(/^mkdir -p \.\.\/vm-(test|release)\/local$/, 'Makes the image folder. <code>local/</code> holds its configuration.'),
    N(/^ssh-keygen -t ed25519 -N '' -f /, 'Makes a new ed25519 key pair with no passphrase, used only to log in to this guest.'),
    N(/^image\/apply\.sh \.\.\/vm-test test$/, 'Writes the SLM start-up, the service users and the boot-image contents into <code>local/snippets</code> for the test image, and ends by printing the build command.'),
    N(/^image\/apply\.sh \.\.\/vm-release release$/, 'The same for the release image. It refuses a keyd built with the debug export.'),
    N(/glovebox-test-launch\.secpol/, 'Joins three files into the test image\'s security policy: the base policy, the learned rules, and the test-launch rules that let the root shell start programs as the services and apps.'),
    N(/^cat policy\/glovebox\.secpol policy\/glovebox-learned\.secpol > /, 'The release policy: the base policy and the learned rules only. No test-launch rules.'),
    N(/^cd \.\.\/vm-(test|release)$/, 'Into the image folder.'),
    N(/^mkqnximage /, null),
    N(/^truncate -s 256M vault\.img/, 'An empty 256 MB disk file. The guest sees it as <code>/dev/hd1</code>, where the vaults live.'),
    N(/^truncate -s 1M keystore\.img/, 'A 1 MB disk, <code>/dev/hd2</code>: keyd\'s raw keystore.'),
    N(/vm-plain\/local\/snippets && cd /, 'Makes the plain image\'s folder and moves into it.'),
    N(/mkqnx6fs=sbin\/mkqnx6fs/, 'Adds <code>mkqnx6fs</code> to the plain image, so the demo can format the head unit\'s data disk.'),
    N(/^truncate -s 256M enc\.img/, '<code>/dev/hd1</code> on the plain guest. The demo doesn\'t use it.'),
    N(/^truncate -s 64M plain\.img/, 'A 64 MB data disk, <code>/dev/hd2</code>: where the plain head unit keeps its profiles.'),
    N(/^GloveBox\/demo\/demo\.sh vm-test /, 'Runs the whole story: the baseline on the plain unit, then every Glovebox chapter with its checks. Evidence goes to <code>results/</code>. Pauses after each chapter.'),
    N(/^GloveBox\/demo\/demo\.sh -y /, 'The same, straight through with no pauses: about 6 minutes.'),
    N(/^results\/console\.sh$/, 'Follows the car\'s audit log live in gbconsole, verifying each record as it arrives.'),
    N(/release-check\.sh/, 'Blanks the guest\'s disks, boots it, checks that only auditd runs before provisioning, provisions it and reboots. Then it checks what the image leaves out and what root cannot do, verifies the audit log, and stops the guest.')
  ];
  function logical(text) {
    var raw = text.replace(/\n$/, '').split('\n'), out = [], i = 0;
    while (i < raw.length) {
      var start = i, s = raw[i];
      while (/\\\s*$/.test(raw[i]) && i + 1 < raw.length) { i++; s = s.replace(/\\\s*$/, ' ') + raw[i].trim(); }
      var bare = s.replace(/\s+#\s.*$/, '').trim();
      if (bare && !/^#(?!!)/.test(bare)) out.push({ line: start, n: i - start + 1, show: raw[start].trim(), cmd: bare });
      i++;
    }
    return out;
  }
  function noteFor(cmd) {
    for (var i = 0; i < NOTES.length; i++) if (NOTES[i].re.test(cmd)) return NOTES[i].html === null ? mkqNote(cmd) : NOTES[i].html;
    return null;
  }

  /* ------------------------------------------------------------ paths */
  function subPaths(t) {
    var w = store.get('work', '').trim(), s = store.get('sdp', '').trim();
    if (w) t = t.split('<work>').join(w);
    if (s) t = t.split('<SDP>').join(s);
    return t;
  }

  /* ------------------------------------------------------------ typing a code block */
  function charW(pre) {
    var probe = document.createElement('span'); probe.textContent = 'MMMMMMMMMMMMMMMMMMMM';
    probe.style.cssText = 'position:absolute;visibility:hidden;white-space:pre';
    (pre.querySelector('code') || pre).appendChild(probe);
    var w = probe.getBoundingClientRect().width / 20; probe.remove(); return w || 8;
  }
  function bgOf(e) {
    while (e) { var c = getComputedStyle(e).backgroundColor; if (c && c !== 'transparent' && !/rgba\(.*,\s*0\)$/.test(c)) return c; e = e.parentElement; }
    return '#0b0b0c';
  }
  function typePre(pre, done) {
    if (RM || pre.dataset.fxTyped) { done && done(); return; }
    pre.dataset.fxTyped = '1';
    var text = (pre.textContent || '').replace(/\n$/, ''), lines = text.split('\n');
    var cs = getComputedStyle(pre), lh = parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.45;
    var codeEl = pre.querySelector('code');
    if (codeEl) { var cc = getComputedStyle(codeEl); if (parseFloat(cc.lineHeight)) lh = parseFloat(cc.lineHeight); }
    var padL = parseFloat(cs.paddingLeft) || 0, padT = parseFloat(cs.paddingTop) || 0, cw = charW(pre), bg = bgOf(pre);
    if (pre.clientHeight < 4) { done && done(); return; }
    pre.classList.add('fx-typing');
    var c1 = el('div', 'fx-cover'), c2 = el('div', 'fx-cover'), car = el('div', 'fx-caret');
    c1.style.background = c2.style.background = bg;
    pre.appendChild(c1); pre.appendChild(c2); pre.appendChild(car);
    var total = text.length, cps = Math.max(110, total / 2.2), li = 0, col = 0, last = performance.now(), acc = 0, finished = false;
    function place() {
      var W = Math.max(pre.scrollWidth, pre.clientWidth), H = Math.max(pre.scrollHeight, pre.clientHeight);
      var top = padT + li * lh, left = padL + col * cw;
      c1.style.cssText = 'top:' + top + 'px;left:' + left + 'px;width:' + Math.max(0, W - left) + 'px;height:' + lh + 'px;background:' + bg;
      c2.style.cssText = 'top:' + (top + lh) + 'px;left:0;width:' + W + 'px;height:' + Math.max(0, H - top - lh) + 'px;background:' + bg;
      car.style.cssText = 'top:' + (top + lh * 0.12) + 'px;left:' + left + 'px;height:' + (lh * 0.8) + 'px';
    }
    function finish() {
      if (finished) return; finished = true; c1.remove(); c2.remove(); car.remove(); pre.classList.remove('fx-typing');
      pre.removeEventListener('click', finish); done && done();
    }
    pre.addEventListener('click', finish);
    place();
    (function frame(now) {
      if (finished) return;
      acc += (now - last) / 1000 * cps; last = now;
      var k = Math.floor(acc); acc -= k;
      while (k-- > 0 && li < lines.length) {
        col++;
        if (col > lines[li].length) { li++; col = 0; }
        if (col % 3 === 0) tick(0.06);
      }
      if (li >= lines.length) { finish(); return; }
      place(); requestAnimationFrame(frame);
    })(last);
  }

  /* ------------------------------------------------------------ decorate code blocks */
  function hl(pre, row) {
    var old = pre.querySelector('.fx-hl'); if (old) old.remove();
    if (!row) return;
    var cs = getComputedStyle(pre), codeEl = pre.querySelector('code');
    var lh = parseFloat((codeEl && getComputedStyle(codeEl).lineHeight) || cs.lineHeight) || parseFloat(cs.fontSize) * 1.45;
    var b = el('div', 'fx-hl'); pre.style.position = 'relative';
    b.style.top = (parseFloat(cs.paddingTop) + row.line * lh) + 'px'; b.style.height = (row.n * lh) + 'px';
    pre.appendChild(b);
  }
  function label(pre) {
    var t = pre.textContent, lang = (pre.querySelector('code') || {}).className || '';
    if (/# start\.sh/.test(t)) return 'FILE · START.SH';
    if (/^#!\/bin\/sh[\s\S]*exec ssh /.test(t)) return 'FILE · SSH.SH';
    if (/language-text/.test(lang)) return 'FOLDER LAYOUT';
    return 'TERMINAL · SH';
  }
  function decorate(pre) {
    if (pre.dataset.fx || pre.closest('.fx-replay,.fx-play,.fx-console')) return;
    pre.dataset.fx = '1';
    var raw = pre.textContent.replace(/\n$/, '');
    var isText = /language-text/.test((pre.querySelector('code') || {}).className || '');
    var bar = el('div', 'fx-bar', '<span class="lbl"><i>&#9679;</i>' + label(pre) + '</span><span class="btns"></span>');
    var btns = bar.querySelector('.btns');
    var copy = el('button', '', 'COPY'); copy.type = 'button';
    copy.onclick = function () {
      var txt = subPaths(raw);
      function show(t, cls) { copy.textContent = t; if (cls) copy.classList.add(cls); setTimeout(function () { copy.textContent = 'COPY'; copy.classList.remove('ok'); }, 1500); }
      function ok() { show('COPIED', 'ok'); blip(1760, 0.03); }
      function legacy() {
        var ta = document.createElement('textarea'), done = false; ta.value = txt; ta.setAttribute('readonly', '');
        ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0'; document.body.appendChild(ta); ta.select();
        try { done = document.execCommand('copy'); } catch (e) { done = false; }
        ta.remove();
        if (done) ok();
        else { show('SELECT + CTRL-C'); var r = document.createRange(); r.selectNodeContents(pre); var s = getSelection(); s.removeAllRanges(); s.addRange(r); }
      }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(ok, legacy);
      else legacy();
    };
    var rows = isText ? [] : logical(raw).map(function (r) { r.html = noteFor(r.cmd); return r; }).filter(function (r) { return r.html; });
    var panel = null, ex = null;
    if (rows.length) {
      ex = el('button', '', 'EXPLAIN'); ex.type = 'button'; ex.setAttribute('aria-expanded', 'false');
      panel = el('div', 'fx-explain'); panel.hidden = true;
      rows.forEach(function (r) {
        var d = el('div', 'row', '<div class="cmd">' + esc(r.show) + '</div><div class="why">' + r.html + '</div>');
        d.onmouseenter = function () { hl(pre, r); }; d.onmouseleave = function () { hl(pre, null); };
        panel.appendChild(d);
      });
      ex.onclick = function () { var open = panel.hidden; showPanel(panel, ex, open, true); };
      btns.appendChild(ex);
    }
    btns.appendChild(copy);
    pre.parentNode.insertBefore(bar, pre);
    if (panel) pre.parentNode.insertBefore(panel, pre.nextSibling);
    pre._fx = { panel: panel, ex: ex };
  }
  function showPanel(panel, ex, open, sound) {
    panel.hidden = !open; ex.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open && !RM) {
      $$('.row', panel).forEach(function (r, i) {
        r.style.opacity = '0'; r.style.transform = 'translateX(-6px)'; r.style.transition = 'none';
        setTimeout(function () { r.style.transition = 'opacity .25s, transform .25s'; r.style.opacity = '1'; r.style.transform = 'none'; tick(0.08); }, 90 * i + 30);
      });
    }
    if (sound) blip(open ? 990 : 660, 0.03);
  }

  /* ------------------------------------------------------------ evidence */
  var cache = {};
  function load(name) {
    if (!cache[name]) cache[name] = fetch('replay/' + name).then(function (r) { if (!r.ok) throw new Error(r.status); return r.text(); });
    return cache[name];
  }
  function colour(txt) {
    var L = esc(txt).split('\n');
    L[0] = '<span class="k-bar">' + L[0] + '</span>';
    return L.join('\n')
      .replace(/( State\s+)(LOCKDOWN[^|]*?)(\s*\|)/g, '$1<span class="k-lock">$2</span>$3')
      .replace(/(OPEN for driver \d)/g, '<span class="k-ok">$1</span>')
      .replace(/(HEALTHY[^|]*?)(\s{2,})/g, '<span class="k-ok">$1</span>$2')
      .replace(/(BLIND[^|]*?|EVENT GAP|lockdown ON)(?=\s)/g, '<span class="k-lock">$1</span>')
      .replace(/^(\|\s+\d+\s+[\d.]+s )CRITICAL(.*?)(\s*\|\|)/gm, '$1<span class="k-crit">CRITICAL$2</span>$3')
      .replace(/(\|\| )(\d+ CRITICAL[^|]*)/g, '$1<span class="k-crit">$2</span>')
      .replace(/ (HIGH)(\s)/g, ' <span class="k-high">$1</span>$2').replace(/(\|\| \d+ )(HIGH)/g, '$1<span class="k-high">$2</span>')
      .replace(/ (MEDIUM)(\s)/g, ' <span class="k-med">$1</span>$2').replace(/ (LOW)(\s)/g, ' <span class="k-low">$1</span>$2')
      .replace(/ (INFO)(\s)/g, ' <span class="k-info">$1</span>$2');
  }
  function fit(box) {
    var pre = box.querySelector('pre'); if (!pre) return;
    var w = box.clientWidth - 12; if (w > 0) pre.style.fontSize = Math.max(4, w / (150 * 0.6)) + 'px';
  }
  window.addEventListener('resize', function () { $$('.fx-console').forEach(fit); });
  function zoomable(con) {
    con.appendChild(el('span', 'zh', 'click to enlarge'));
    con.addEventListener('click', function () {
      var src = con.querySelector('pre'); if (!src || !src.innerHTML) return;
      var z = el('div', '', '<div class="k">ESC / click to close</div><div class="in"><pre></pre></div>'); z.id = 'fx-zoom';
      var p = z.querySelector('pre'); p.innerHTML = src.innerHTML; document.body.appendChild(z);
      p.style.fontSize = Math.max(8, (z.querySelector('.in').clientWidth - 22) / (150 * 0.6)) + 'px';
      function close() { z.remove(); document.removeEventListener('keydown', key); }
      function key(e) { if (e.key === 'Escape') close(); }
      z.onclick = close; document.addEventListener('keydown', key); blip(600, 0.03);
    });
  }

  function typeLines(out, lines, cps, done) {
    out.textContent = '';
    var i = 0;
    (function next() {
      if (i >= lines.length) { done && done(); return; }
      var L = lines[i++], d = document.createElement('div');
      if (/^(OK|PASS|ALL)|\bPASS\b/.test(L)) d.className = 'ok';
      if (/^(FAULT|FOUND)/.test(L)) d.className = 'bad';
      out.appendChild(d);
      if (RM) { d.textContent = L; next(); return; }
      var k = 0, step = Math.max(1, Math.round(L.length / 40));
      (function t() { k += step; d.textContent = L.slice(0, k); if (k % 6 === 0) tick(0.05); out.scrollTop = out.scrollHeight;
        if (k < L.length) setTimeout(t, 1000 / cps); else { if (d.className === 'ok') blip(1500, 0.025); setTimeout(next, 60); } })();
    })();
  }
  function player(pre, title, file, note, pick) {
    var box = el('div', 'fx-play', '<div class="top">&#9654; REAL OUTPUT <span>' + esc(title) + '</span><button type="button">PLAY</button></div><pre class="out"></pre>' + (note ? '<div class="note">' + note + '</div>' : ''));
    var anchor = pre._fx && pre._fx.panel ? pre._fx.panel : pre;
    anchor.parentNode.insertBefore(box, anchor.nextSibling);
    var out = box.querySelector('.out'), btn = box.querySelector('button');
    out.textContent = '[ press PLAY ]';
    btn.onclick = function () {
      btn.disabled = true; btn.textContent = '...';
      load(file).then(function (t) {
        var lines = t.replace(/\n$/, '').split('\n'); if (pick) lines = pick(lines);
        typeLines(out, lines, 220, function () { btn.disabled = false; btn.textContent = 'REPLAY'; });
      }).catch(function () { out.textContent = 'Could not load replay/' + file + '. Run codelab/export.sh, or open evidence/ in the repo.'; btn.disabled = false; btn.textContent = 'PLAY'; });
    };
  }
  function consoleShot(pre, frame, title) {
    var box = el('div', 'fx-play', '<div class="top">&#9654; SAVED SCREEN <span>' + esc(title) + '</span><button type="button">SHOW</button></div><div class="fx-console" style="min-height:0"><pre></pre></div>');
    var anchor = pre._fx && pre._fx.panel ? pre._fx.panel : pre;
    anchor.parentNode.insertBefore(box, anchor.nextSibling);
    var con = box.querySelector('.fx-console'), p = con.querySelector('pre'), btn = box.querySelector('button');
    zoomable(con);
    btn.onclick = function () {
      load('frames/' + frame + '.txt').then(function (t) { p.innerHTML = colour(t); fit(con); con.classList.remove('swap'); void con.offsetWidth; con.classList.add('swap'); blip(300, 0.03); btn.textContent = 'SHOWN'; })
        .catch(function () { p.textContent = 'Could not load the saved screen.'; });
    };
  }

  /* ------------------------------------------------------------ the demo replay */
  var CH = [
    { m: '==== BASELINE: a typical', l: 'BASELINE', f: null, c: 'No Glovebox. Two drivers\' data is kept as plain files, the unit is factory reset, and gbcarve still finds every record on its disk.' },
    { m: '==== A NEW CAR', l: 'NEW CAR', f: '00-new-car', c: 'The same QNX 8.0 head unit with Glovebox. The policy is enforced, the car is provisioned, and SLM starts five services, each under its own security type.' },
    { m: '==== S1:', l: 'S1 DRIVERS', f: '01-two-drivers', c: 'Each driver gets an encrypted vault. While B drives, A\'s history doesn\'t exist for the apps, and a wrong PIN is refused.' },
    { m: '==== S2:', l: 'S2 PARKED', f: '02-parked', c: 'A recovery code replaces the lost phone, and the old phone is refused. Car off: both encryption domains lock, and the parked car\'s disks hold no driver data.' },
    { m: '==== S3:', l: 'S3 MALAPP', f: '03-malapp', c: 'A downloaded app tries to read contacts, pose as the vault, unlock a vault, read the raw disk and run a dropped script. Every step is refused, and sentryd kills it (L3).' },
    { m: '==== S4:', l: 'S4 CRASH', f: '04-crash', c: 'A downloaded app\'s crash leaves a core file: that is the control. The dumper may not read the navigation app\'s or keyd\'s memory, so no driver data reaches the disk.' },
    { m: '==== S5:', l: 'S5 TRACE', f: '05-trace', c: 'An app tries to take the kernel trace the monitor watches. It is refused, and that is critical (R02): sentryd locks every vault (L4).' },
    { m: '==== S6:', l: 'S6 BLIND', f: '06-flood', c: 'With the monitor stopped, vaultd locks every vault by itself. Restarted with only two trace buffers, the monitor loses events, reports the gap (R12) and locks down.' },
    { m: '==== THE MONITOR\'S CANARY', l: 'CANARY', f: '07-canary', c: 'Someone kills canaryd. sentryd notices the silence, goes BLIND and locks the vaults, and SLM restarts the canary.' },
    { m: '==== HANDOVER', l: 'HANDOVER', f: '08-handover', c: 'The car is sold. Each erased vault gets a signed certificate, the next boot overwrites the vault and keystore, and no driver data or old keys remain.' },
    { m: '==== S7:', l: 'S7 FORGERY', f: '08b-spoof', c: 'keyd acts as if it were compromised and tries to forge audit records. The kernel supplies the caller\'s type, so every forgery is refused.' },
    { m: '==== S8:', l: 'S8 AUDIT LOG', f: '09-final', c: 'The whole log verifies against the car\'s key. Edit one record in a copy, and gbverify names it.' }
  ];
  function replay(pre) {
    var box = el('div', 'fx-replay',
      '<div class="top"><div class="title"><i></i>TAPE REPLAY · SAVED DEMO RUN</div>' +
      '<div class="ctl"><button type="button" data-a="play">&#9654; PLAY</button><button type="button" data-a="rew">&#9664;&#9664; REW</button>' +
      '<button type="button" data-s="1" class="on">1x</button><button type="button" data-s="3">3x</button><button type="button" data-s="8">8x</button>' +
      '<button type="button" data-a="end">END &#9654;&#9654;</button></div></div>' +
      '<div class="chaps"></div><div class="panes"><pre class="term"></pre><div class="side"><div class="fx-console"><pre></pre>' +
      '<div class="off">NO GLOVEBOX ON THIS CAR<small>no audit log to show</small></div></div>' +
      '<div class="cap"><div class="l"></div><div class="t"></div></div></div></div>' +
      '<div class="meter"><span class="mt"></span><div class="bar"><div></div></div><span>evidence/demo-run/transcript.txt + frames/</span></div>');
    var anchor = pre._fx && pre._fx.panel ? pre._fx.panel : pre;
    anchor.parentNode.insertBefore(box, anchor.nextSibling);
    var term = $('.term', box), con = $('.fx-console', box), cpre = $('pre', con), off = $('.off', con),
      capL = $('.cap .l', box), capT = $('.cap .t', box), mBar = $('.meter .bar div', box), mTxt = $('.meter .mt', box), chips = $('.chaps', box);
    zoomable(con);
    var lines = null, li = 0, playing = false, speed = 1, timer = null, cur = -1, frame, passB = 0, passG = 0, baseDone = false, capTimer = null;
    CH.forEach(function (c, i) { var b = el('button', '', c.l); b.type = 'button'; b.onclick = function () { jump(i); }; chips.appendChild(b); c.b = b; });
    function meter() {
      if (!baseDone) { mTxt.innerHTML = 'BASELINE <b>' + passB + '/5</b>'; mBar.style.width = (passB / 5 * 100) + '%'; }
      else { mTxt.innerHTML = 'GLOVEBOX <b>' + passG + '/89</b>'; mBar.style.width = (passG / 89 * 100) + '%'; }
    }
    function setFrame(name) {
      if (name === frame) return; frame = name;
      con.classList.remove('swap'); void con.offsetWidth; con.classList.add('swap'); blip(300, 0.03);
      if (!name) { off.style.display = 'flex'; cpre.innerHTML = ''; return; }
      off.style.display = 'none';
      load('frames/' + name + '.txt').then(function (t) { if (frame === name) { cpre.innerHTML = colour(t); fit(con); } });
    }
    function typeCap(txt) {
      clearInterval(capTimer); if (RM) { capT.textContent = txt; return; }
      var k = 0; capT.textContent = '';
      capTimer = setInterval(function () { k += 2; capT.textContent = txt.slice(0, k); if (k >= txt.length) clearInterval(capTimer); }, 22);
    }
    function setChap(k) {
      if (k === cur) return; cur = k;
      CH.forEach(function (c, i) { c.b.classList.toggle('on', i === k); if (i < k) c.b.classList.add('seen'); });
      capL.textContent = 'CH ' + ('0' + (k + 1)).slice(-2) + ' · ' + CH[k].l; typeCap(CH[k].c); setFrame(CH[k].f);
    }
    function chapAt(n) { var k = 0; CH.forEach(function (c, i) { if (n >= c.line) k = i; }); return k; }
    function cls(l) {
      if (/^==== /.test(l)) return 'hd';
      if (/^(car#|host\$)/.test(l)) return 'cmd';
      if (/^\s+PASS /.test(l)) return 'pass';
      if (/^ALL \d+ CHECKS PASSED/.test(l)) return 'all';
      if (/^(FOUND |RESULT FOUND|FAULT )/.test(l)) return 'found';
      if (/^[A-Z][a-z']+[ ,]/.test(l) && /[a-z]/.test(l) && !/^(Memory|Killed|Every PIN)/.test(l) && !/=/.test(l)) return 'say';
      return 'out';
    }
    function count(l) {
      if (/^\s+PASS /.test(l)) { if (baseDone) passG++; else passB++; }
      if (/^ALL 5 CHECKS PASSED/.test(l)) baseDone = true;
    }
    function add(l, k, instant, cb) {
      var sp = el('span', k);
      if (k === 'pass') { sp.innerHTML = '   <b>PASS</b>' + esc(l.replace(/^\s+PASS /, '')); }
      term.appendChild(sp); term.appendChild(document.createTextNode('\n'));
      count(l); meter();
      if (k === 'pass') { if (!instant) blip(1500, 0.025); cb(); return; }
      if (instant || k !== 'cmd' || RM) { sp.textContent = l; cb(); return; }
      var i = 0, c = el('span', 'cur'); sp.after(c);
      var iv = setInterval(function () {
        i += Math.max(1, Math.round(speed)); sp.textContent = l.slice(0, i); if (i % 3 === 0) tick(0.06); term.scrollTop = term.scrollHeight;
        if (i >= l.length) { clearInterval(iv); c.remove(); cb(); }
      }, 1000 / (70 * speed));
    }
    function step() {
      if (!playing) return;
      if (li >= lines.length) { playing = false; ui(); return; }
      var l = lines[li], k = cls(l); setChap(chapAt(li));
      if (/^FAULT /.test(l)) setFrame('09-tampered');
      li++;
      add(l, k, false, function () {
        term.scrollTop = term.scrollHeight;
        var d = k === 'hd' ? 900 : k === 'cmd' ? 380 : k === 'say' ? 240 : k === 'pass' ? 200 : k === 'all' ? 1500 : (l.length ? 40 : 110);
        if (/^none |hex pattern|^\s+\d+ \S+_t /.test(l)) d = 12;
        timer = setTimeout(step, d / speed);
      });
    }
    function reset() { clearTimeout(timer); term.innerHTML = ''; li = 0; passB = 0; passG = 0; baseDone = false; cur = -1; }
    function jump(k) {
      ready(function () {
        reset();
        for (; li < CH[k].line; li++) count(lines[li]);
        meter(); setChap(k); playing = true; ui(); step();
      });
    }
    function ui() { $('[data-a=play]', box).innerHTML = playing ? '|| PAUSE' : '&#9654; PLAY'; }
    function ready(fn) {
      if (lines) { fn(); return; }
      load('transcript.txt').then(function (t) {
        lines = t.replace(/\n$/, '').split('\n');
        CH.forEach(function (c) { c.line = Math.max(0, lines.findIndex(function (l) { return l.indexOf(c.m) === 0; })); });
        fn();
      }).catch(function () { term.textContent = 'Could not load replay/transcript.txt. Run codelab/export.sh, or read evidence/demo-run/transcript.txt in the repo.'; });
    }
    $('[data-a=play]', box).onclick = function () {
      ac() && AC.resume && AC.resume();
      if (playing) { playing = false; clearTimeout(timer); ui(); return; }
      ready(function () { if (li >= lines.length) { jump(0); return; } playing = true; ui(); step(); });
    };
    $('[data-a=rew]', box).onclick = function () { playing = false; reset(); meter(); frame = undefined; setChap(0); ui(); };
    $('[data-a=end]', box).onclick = function () {
      ready(function () {
        playing = false; reset();
        lines.forEach(function (l) { add(l, cls(l), true, function () {}); }); li = lines.length;
        setChap(CH.length - 1); setFrame('09-tampered'); term.scrollTop = term.scrollHeight; ui();
      });
    };
    $$('[data-s]', box).forEach(function (b) { b.onclick = function () { speed = +b.dataset.s; $$('[data-s]', box).forEach(function (x) { x.classList.toggle('on', x === b); }); }; });
    meter(); capL.textContent = 'CH 01 · BASELINE'; capT.textContent = CH[0].c; term.textContent = '[ press PLAY: the demo replays from its saved transcript ]';
    return box;
  }

  /* ------------------------------------------------------------ the console tape (gbconsole step) */
  var FR = [['00-new-car', 'NEW CAR'], ['01-two-drivers', 'S1 TWO DRIVERS'], ['02-parked', 'S2 PARKED'], ['03-malapp', 'S3 MALICIOUS APP'],
    ['04-crash', 'S4 CRASHES'], ['05-trace', 'S5 TRACE GRAB'], ['06-flood', 'S6 MONITOR BLIND'], ['07-canary', 'CANARY KILLED'],
    ['08-handover', 'HANDOVER'], ['08b-spoof', 'S7 FORGERY'], ['09-final', 'S8 FINAL LOG'], ['09-tampered', 'S8 TAMPERED COPY']];
  function ctape(pre) {
    var box = el('div', 'fx-replay fx-ctape',
      '<div class="top"><div class="title"><i></i>CONSOLE TAPE · GBCONSOLE THROUGH THE DEMO</div><div class="ctl"><button type="button" data-a="play">&#9654; PLAY</button></div></div>' +
      '<div class="fx-console"><pre></pre></div><div class="strip"><span class="n" style="min-width:12em">NEW CAR</span><input type="range" min="0" max="' + (FR.length - 1) + '" value="0" aria-label="Snapshot"></div>');
    var anchor = pre._fx && pre._fx.panel ? pre._fx.panel : pre;
    anchor.parentNode.insertBefore(box, anchor.nextSibling);
    var con = $('.fx-console', box), p = $('pre', con), rng = $('input', box), nm = $('.n', box), btn = $('[data-a=play]', box), iv = null;
    zoomable(con);
    function show(i) {
      rng.value = i; nm.textContent = (i + 1) + '/' + FR.length + '  ' + FR[i][1];
      load('frames/' + FR[i][0] + '.txt').then(function (t) { p.innerHTML = colour(t); fit(con); con.classList.remove('swap'); void con.offsetWidth; con.classList.add('swap'); blip(300, 0.03); })
        .catch(function () { p.textContent = 'Could not load replay/frames/. Run codelab/export.sh.'; });
    }
    rng.oninput = function () { show(+rng.value); };
    btn.onclick = function () {
      if (iv) { clearInterval(iv); iv = null; btn.innerHTML = '&#9654; PLAY'; return; }
      btn.textContent = '|| PAUSE';
      iv = setInterval(function () { var i = (+rng.value + 1) % FR.length; show(i); if (i === FR.length - 1) { clearInterval(iv); iv = null; btn.innerHTML = '&#9654; PLAY'; } }, 2600);
    };
    show(0);
  }

  /* ------------------------------------------------------------ paths panel */
  function pathsPanel(pre) {
    var box = el('div', 'fx-paths', '<div class="h">LOAD YOUR PATHS INTO THE TAPE</div><p>Optional. Every COPY button on this page then puts in your folders for <code>&lt;work&gt;</code> and <code>&lt;SDP&gt;</code>. Stored only in this browser.</p>' +
      '<div class="row"><div><label>&lt;work&gt; folder</label><input data-k="work" spellcheck="false" placeholder="/path/to/work"></div>' +
      '<div><label>&lt;SDP&gt; folder</label><input data-k="sdp" spellcheck="false" placeholder="/path/to/qnx800"></div></div>');
    var bar = pre.previousElementSibling && pre.previousElementSibling.classList.contains('fx-bar') ? pre.previousElementSibling : pre;
    bar.parentNode.insertBefore(box, bar);
    $$('input', box).forEach(function (i) { i.value = store.get(i.dataset.k, ''); i.oninput = function () { store.set(i.dataset.k, i.value); }; });
  }

  /* ------------------------------------------------------------ screen layer */
  function grainTiles() {
    var urls = [];
    for (var t = 0; t < 4; t++) {
      var c = document.createElement('canvas'); c.width = c.height = 256;
      var x = c.getContext('2d'), im = x.createImageData(256, 256), d = im.data;
      for (var i = 0; i < d.length; i += 4) {
        var v = Math.random(), w = v > 0.5 ? 255 : 0;
        d[i] = d[i + 1] = d[i + 2] = w; d[i + 3] = Math.floor(Math.abs(v - 0.5) * 2 * 110);
      }
      x.putImageData(im, 0, 0); urls.push('url(' + c.toDataURL() + ')');
    }
    return urls;
  }
  function screen() {
    if (store.get('fxoff', false)) document.body.classList.add('fx-off');
    document.body.appendChild(el('div', 'fx-scan')); document.body.appendChild(el('div', 'fx-vig'));
    var flash = el('div'); flash.id = 'fx-flash'; document.body.appendChild(flash);
    if (!RM) {
      var g = el('div'); g.id = 'fx-grain'; document.body.appendChild(g);
      var tiles = grainTiles(), n = 0;
      g.style.backgroundImage = tiles[0];
      setInterval(function () {
        if (document.hidden || document.body.classList.contains('fx-off')) return;
        n = (n + 1) % tiles.length; g.style.backgroundImage = tiles[n];
        g.style.backgroundPosition = Math.floor(Math.random() * 256) + 'px ' + Math.floor(Math.random() * 256) + 'px';
      }, 70);
    }
    var vf = el('div', '',
      '<div class="corner c1"></div><div class="corner c2"></div><div class="corner c3"></div><div class="corner c4"></div>' +
      '<div class="tl"><div class="rec"><i></i>REC</div><div class="chap">TAPE 01</div></div>' +
      '<div class="tr"><div class="sp">SP <span class="batt"><span></span></span></div>' +
      '<div class="btns"><button type="button" data-k="snd">SOUND</button><button type="button" data-k="fx">FX</button></div></div>' +
      '<div class="bl">DEC.14.2026</div><div class="br tc">0:00:00:00</div>');
    vf.id = 'fx-vf'; document.body.appendChild(vf);
    var sb = $('[data-k=snd]', vf), fb = $('[data-k=fx]', vf);
    sb.setAttribute('aria-pressed', snd); fb.setAttribute('aria-pressed', !store.get('fxoff', false));
    sb.onclick = function () { snd = !snd; store.set('snd', snd); sb.setAttribute('aria-pressed', snd); if (snd) { ac() && AC.resume && AC.resume(); blip(1320, 0.04); } };
    fb.onclick = function () { var on = document.body.classList.toggle('fx-off'); store.set('fxoff', on); fb.setAttribute('aria-pressed', !on); };
    // keep the overlay on the content area's corners, and only where the margins beside the card are wide enough
    function layout() {
      var m = $('#main'), card = $('google-codelab-step[selected] .instructions');
      if (!m) { vf.classList.remove('on'); return; }
      var r = m.getBoundingClientRect(), cr = card ? card.getBoundingClientRect() : null;
      var gap = cr ? Math.min(cr.left - r.left, r.right - cr.right) : 0;
      if (gap < 175 || r.width < 600) { vf.classList.remove('on'); return; }
      vf.style.left = r.left + 'px'; vf.style.top = r.top + 'px'; vf.style.width = r.width + 'px'; vf.style.height = r.height + 'px';
      vf.classList.add('on');
    }
    window.addEventListener('resize', layout); setInterval(layout, 1000); setTimeout(layout, 300);
    var t0 = performance.now();
    setInterval(function () {
      var f = Math.floor((performance.now() - t0) / 1000 * 30), s = Math.floor(f / 30);
      var v = Math.floor(s / 3600) + ':' + ('0' + Math.floor(s / 60) % 60).slice(-2) + ':' + ('0' + s % 60).slice(-2) + ':' + ('0' + f % 30).slice(-2);
      $('.tc', vf).textContent = v; var b = $('#fx-boot .tc'); if (b) b.textContent = v;
    }, 66);
    vf._layout = layout;
    return vf;
  }
  function boot() {
    if (RM) return;
    try { if (sessionStorage.getItem('gbfx:booted')) return; sessionStorage.setItem('gbfx:booted', '1'); } catch (e) {}
    var b = el('div', '', '<div class="p">PLAY &#9654;</div><div class="t"></div><div class="s"></div><button type="button">[ INSERT TAPE &#9654; ]</button>' +
      '<div class="k">press any key to skip</div><div class="d">QNX 8.0</div><div class="tc">0:00:00:00</div>');
    b.id = 'fx-boot'; document.body.appendChild(b);
    function gone() { if (b.classList.contains('out')) return; b.classList.add('out'); blip(220, 0.05); setTimeout(function () { b.remove(); }, 520); document.removeEventListener('keydown', gone); }
    function type(e, s, cps, cb) { var i = 0; var iv = setInterval(function () { i++; e.textContent = s.slice(0, i); if (i % 2) tick(0.07); if (i >= s.length) { clearInterval(iv); cb && cb(); } }, 1000 / cps); }
    type($('.t', b), 'GLOVEBOX · QNX 8.0', 18, function () { type($('.s', b), 'build it · break into it · watch it hold', 30, function () { $('button', b).classList.add('show'); }); });
    $('button', b).onclick = function (e) { e.stopPropagation(); snd = true; store.set('snd', true); var sb = $('#fx-vf [data-k=snd]'); if (sb) sb.setAttribute('aria-pressed', true); ac() && AC.resume && AC.resume(); gone(); };
    b.onclick = gone; document.addEventListener('keydown', gone);
  }

  /* ------------------------------------------------------------ steps */
  function init() {
    var steps = $$('google-codelab-step');
    if (!steps.length) return;
    var osd = screen(); boot();
    var seen = store.get('seen', {}), total = steps.length;
    function battery() {
      var n = steps.filter(function (s) { return seen[s.getAttribute('label')]; }).length;
      $('.batt span', osd).style.width = (n / total * 100) + '%';
      return n;
    }
    // decorate every code block once
    steps.forEach(function (s) {
      $$('pre', s).forEach(decorate);
      $$('pre', s).forEach(function (pre) {
        var t = pre.textContent;
        if (/gbverify -f \$FP evidence\/demo-run\/audit\.log/.test(t)) player(pre, 'evidence/demo-run/gbverify-audit.txt', 'gbverify-audit.txt');
        else if (/gbverify -f \$FP changed\.log/.test(t)) player(pre, 'evidence/demo-run/gbverify-tampered.txt', 'gbverify-tampered.txt', 'This is the demo\'s own tampered copy. Your byte lands at offset 40,000, so your record number can differ.');
        else if (/gbconsole -f \$FP evidence/.test(t)) consoleShot(pre, '09-final', 'evidence/demo-run/frames/09-final.txt');
        else if (/^GloveBox\/demo\/demo\.sh /m.test(t)) replay(pre);
        else if (/^results\/console\.sh/m.test(t)) ctape(pre);
        else if (/release-check\.sh/.test(t)) player(pre, 'evidence/release-image/checks.txt', 'release-checks.txt', null, function (L) { return L.concat(['', L.filter(function (x) { return /^PASS /.test(x); }).length + ' checks, all PASS']); });
        else if (/^<work>\/$/m.test(t)) pathsPanel(pre);
      });
    });
    steps.forEach(function (s, i) {
      var t = $('.step-title', s);
      if (t) t.setAttribute('data-tape', 'TAPE ' + ('0' + (i + 1)).slice(-2) + ' of ' + ('0' + total).slice(-2) + ' · Glovebox on QNX 8.0');
    });
    var curIdx = -1, firstSeen = {};
    function onStep(s) {
      var i = steps.indexOf(s); if (i < 0 || i === curIdx) return; curIdx = i;
      var lab = s.getAttribute('label') || '';
      $('.chap', osd).textContent = 'TAPE ' + ('0' + (i + 1)).slice(-2) + '/' + ('0' + total).slice(-2);
      osd._layout && setTimeout(osd._layout, 50);
      if (!RM) { var f = $('#fx-flash'); f.classList.remove('go'); void f.offsetWidth; f.classList.add('go'); }
      blip(180, 0.03);
      var title = $('.step-title', s);
      if (title && !RM && !firstSeen[lab] && title.children.length === 0) {
        var full = title.textContent, k = 0; title.textContent = '';
        var iv = setInterval(function () { k++; title.textContent = full.slice(0, k); if (k % 2) tick(0.06); if (k >= full.length) clearInterval(iv); }, 22);
      }
      var wasSeen = !!seen[lab];
      seen[lab] = 1; store.set('seen', seen);
      var n = battery();
      if (!firstSeen[lab]) {
        firstSeen[lab] = 1;
        // type the code blocks in order, then open their explanations
        var pres = $$('pre', s).filter(function (p) { return p.dataset.fx && !p.closest('.fx-replay,.fx-play'); });
        setTimeout(function () {
          (function next(j) {
            if (j >= pres.length) return;
            var p = pres[j];
            typePre(p, function () { if (p._fx && p._fx.panel && !wasSeen) showPanel(p._fx.panel, p._fx.ex, true, false); next(j + 1); });
          })(0);
        }, 260);
      }
      if (n === total && i === total - 1 && !store.get('done', false)) {
        store.set('done', true);
        var d = el('div', '', '<div class="t">TAPE COMPLETE</div><div class="s">ALL ' + total + ' STEPS · 89/89 DEMO CHECKS · 25/25 RELEASE CHECKS</div><button type="button">[ REWIND ]</button>');
        d.id = 'fx-done'; document.body.appendChild(d); setTimeout(function () { d.classList.add('show'); blip(1320, 0.05); setTimeout(function () { blip(1760, 0.05); }, 120); }, 700);
        $('button', d).onclick = function () { d.remove(); };
      }
    }
    function check() { var s = steps.filter(function (x) { return x.hasAttribute('selected'); })[0]; if (s) onStep(s); }
    var mo = new MutationObserver(check);
    steps.forEach(function (s) { mo.observe(s, { attributes: true, attributeFilter: ['selected'] }); });
    battery(); check();
    if (curIdx < 0) setTimeout(check, 800);
  }

  function start() {
    var go = function () { setTimeout(init, 350); };
    if (window.customElements && customElements.whenDefined) {
      var done = false, t = setTimeout(function () { if (!done) { done = true; go(); } }, 4000);
      customElements.whenDefined('google-codelab-step').then(function () { if (!done) { done = true; clearTimeout(t); go(); } });
    } else go();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
