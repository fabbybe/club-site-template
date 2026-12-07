// Public photo gallery: reads the read-only feed of the members portal (only photos the uploader
// consented to AND an officer published). Set data-feed on #gal to your portal's /public/photos.json URL.
(function () {
  var grid = document.getElementById('gal'), status = document.getElementById('gal-status');
  var lb = document.getElementById('lb'), lbImg = document.getElementById('lb-img'), lbCap = document.getElementById('lb-cap');
  var FEED = grid.getAttribute('data-feed'), IMG = FEED.split('/public/')[0] + '/public/img/';
  var items = [], cur = 0, last = null;
  function cap(el, p) {
    el.textContent = p.caption || '';
    var bits = []; if (p.credit) bits.push('Photo by ' + p.credit); if (p.event) bits.push(p.event);
    if (bits.length) { var s = document.createElement('small'); s.textContent = bits.join(' \u00b7 '); el.appendChild(s); }
  }
  function show(i) { cur = (i + items.length) % items.length; lbImg.src = items[cur].url; lbImg.alt = items[cur].caption || 'Club photo'; cap(lbCap, items[cur]); }
  function open(i) { last = document.activeElement; show(i); lb.hidden = false; document.body.style.overflow = 'hidden'; lb.querySelector('.lb-close').focus(); }
  function close() { lb.hidden = true; lbImg.removeAttribute('src'); document.body.style.overflow = ''; if (last) last.focus(); }
  lb.querySelector('.lb-close').onclick = close;
  lb.querySelector('.lb-prev').onclick = function () { show(cur - 1); };
  lb.querySelector('.lb-next').onclick = function () { show(cur + 1); };
  lb.addEventListener('click', function (e) { if (e.target === lb) close(); });
  document.addEventListener('keydown', function (e) {
    if (lb.hidden) return;
    if (e.key === 'Escape') close(); else if (e.key === 'ArrowLeft') show(cur - 1); else if (e.key === 'ArrowRight') show(cur + 1);
  });
  fetch(FEED, { credentials: 'omit', mode: 'cors' })
    .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
    .then(function (d) {
      items = ((d && d.photos) || []).filter(function (p) {
        return p && typeof p.url === 'string' && typeof p.thumb === 'string' && p.url.indexOf(IMG) === 0 && p.thumb.indexOf(IMG) === 0;
      });
      if (!items.length) { status.textContent = 'No member photos yet. Members can share theirs from the members area.'; return; }
      status.textContent = '';
      items.forEach(function (p, i) {
        var f = document.createElement('figure'), a = document.createElement('a'), im = document.createElement('img'), c = document.createElement('figcaption');
        a.href = p.url; a.addEventListener('click', function (e) { e.preventDefault(); open(i); });
        im.src = p.thumb; im.loading = 'lazy'; im.alt = p.caption || 'Club photo';
        a.appendChild(im); f.appendChild(a); cap(c, p); f.appendChild(c); grid.appendChild(f);
      });
    })
    .catch(function () { status.textContent = 'The gallery is not available right now. Please try again later.'; });
})();
