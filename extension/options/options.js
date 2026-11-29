(function () {
  'use strict';
  var ids = ['enabled', 'notify', 'sampleData'];
  chrome.storage.local.get({ enabled: true, notify: true, sampleData: true }, function (d) {
    ids.forEach(function (id) { document.getElementById(id).checked = d[id] !== false; });
  });
  ids.forEach(function (id) {
    document.getElementById(id).addEventListener('change', function (e) {
      var patch = {}; patch[id] = e.target.checked;
      chrome.storage.local.set(patch, function () {
        document.getElementById('saved').textContent = 'Saved.';
      });
    });
  });
  document.getElementById('clear').addEventListener('click', function () {
    chrome.storage.local.set({ scans: [], scannedCount: 0, flaggedCount: 0 }, function () {
      document.getElementById('saved').textContent = 'Scan history cleared.';
    });
  });
})();
