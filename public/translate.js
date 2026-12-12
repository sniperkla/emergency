/**
 * Free Google Translate auto-translation controller for Emergency Recovery Portal.
 * - Detects the user's browser language automatically when set to "auto".
 * - Allows manual language switching via #langSelect.
 * - Leaves all CLI commands, code blocks, and URLs untouched (class="notranslate").
 * - Degrades silently when offline (portal stays 100% functional in English).
 */
(function () {
  var STORAGE_KEY = 'ep_lang_pref';
  var SUPPORTED = ['en', 'th', 'zh-CN', 'zh-TW', 'ja', 'ko', 'vi', 'id', 'es', 'de', 'fr'];
  var pendingLang = null;

  function detectBrowserLang() {
    var raw = (navigator.language || (navigator.languages && navigator.languages[0]) || 'en').trim();
    var lower = raw.toLowerCase();
    if (lower.startsWith('zh-tw') || lower.startsWith('zh-hk') || lower.startsWith('zh-hant')) return 'zh-TW';
    if (lower.startsWith('zh')) return 'zh-CN';
    var base = lower.split('-')[0];
    return SUPPORTED.indexOf(base) !== -1 ? base : 'en';
  }

  function resolveTargetLang(pref) {
    return pref === 'auto' ? detectBrowserLang() : pref;
  }

  function applyToGoogleCombo(lang, retries) {
    var combo = document.querySelector('.goog-te-combo');
    if (!combo) {
      if (retries > 0) {
        setTimeout(function () { applyToGoogleCombo(lang, retries - 1); }, 350);
      }
      return;
    }

    if (lang === 'en') {
      if (combo.value && combo.value !== 'en') {
        combo.value = 'en';
        combo.dispatchEvent(new Event('change'));
        // Reset translated DOM cleanly back to original English
        setTimeout(function () {
          if (document.documentElement.classList.contains('translated-ltr') ||
              document.documentElement.classList.contains('translated-rtl')) {
            window.location.reload();
          }
        }, 250);
      }
      return;
    }

    if (combo.value !== lang) {
      combo.value = lang;
      combo.dispatchEvent(new Event('change'));
    }
  }

  window.googleTranslateElementInit = function () {
    if (!window.google || !window.google.translate) return;
    new window.google.translate.TranslateElement(
      {
        pageLanguage: 'en',
        includedLanguages: SUPPORTED.join(','),
        autoDisplay: false,
      },
      'google_translate_element'
    );

    if (pendingLang && pendingLang !== 'en') {
      applyToGoogleCombo(pendingLang, 15);
    }
  };

  function initLangPicker() {
    var select = document.getElementById('langSelect');
    if (!select) return;

    var saved = 'auto';
    try {
      saved = localStorage.getItem(STORAGE_KEY) || 'auto';
    } catch (_) {}

    if (saved !== 'auto' && SUPPORTED.indexOf(saved) === -1) {
      saved = 'auto';
    }
    select.value = saved;

    var target = resolveTargetLang(saved);
    pendingLang = target;
    if (target !== 'en') {
      applyToGoogleCombo(target, 20);
    }

    select.addEventListener('change', function () {
      var pref = select.value;
      try {
        localStorage.setItem(STORAGE_KEY, pref);
      } catch (_) {}

      var nextTarget = resolveTargetLang(pref);
      pendingLang = nextTarget;
      applyToGoogleCombo(nextTarget, 10);
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initLangPicker);
  } else {
    initLangPicker();
  }
})();
