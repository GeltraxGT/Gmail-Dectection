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
  function gmail(type, okText, failText) {
    chrome.runtime.sendMessage({ type: type }, function (res) {
      document.getElementById('gmailStatus').textContent = res && res.ok ? okText : failText;
    });
  }
  document.getElementById('gmailConnect').addEventListener('click', function () {
    gmail('MAILGUARD_GMAIL_CONNECT', 'Connected. Open an email in Gmail to see verified authentication.',
      'Not connected. Check the OAuth client_id in manifest.json (see README).');
  });
  document.getElementById('gmailDisconnect').addEventListener('click', function () {
    gmail('MAILGUARD_GMAIL_DISCONNECT', 'Disconnected.', 'Disconnect failed.');
  });
})();
