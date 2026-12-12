// Shared HTML escaping for the admin console (#49).
// Every server value that a console page puts into innerHTML must pass
// through escapeHtml: holder data, interop-log messages and credential
// records can contain text chosen by outsiders. Loaded by AdminLayout.
(function () {
  var ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
  window.escapeHtml = function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"'`]/g, function (c) { return ENTITIES[c]; });
  };
})();
