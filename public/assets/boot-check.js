/* Classic script (not a module) so it still runs where ES modules fail to load.
   If the app never reports itself booted, the visitor gets a visible message instead of dead buttons. */
(function () {
  var shown = false;
  function fail() {
    if (shown) return;
    if (document.documentElement.dataset.booted === '1') return;
    shown = true;
    var el = document.getElementById('bootFallback');
    if (el) el.hidden = false;
  }
  window.__tbBooted = function () {
    document.documentElement.dataset.booted = '1';
    var el = document.getElementById('bootFallback');
    if (el) el.hidden = true;
  };
  window.addEventListener('error', function () {
    if (!document.documentElement.dataset.booted) fail();
  }, true);
  window.addEventListener('unhandledrejection', function () {
    if (!document.documentElement.dataset.booted) fail();
  });
  setTimeout(fail, 9000);
})();
