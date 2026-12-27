(() => {
  "use strict";

  const CommonAuth = (window.CommonAuth = window.CommonAuth || {});

  /**
   * Attaches show/hide behavior to a password toggle button and input pair.
   * @param {{ button?: HTMLElement | null, input?: HTMLInputElement | null, iconShow?: Element | null, iconHide?: Element | null }} elements
   */
  function initPasswordToggle(elements) {
    const { button, input, iconShow, iconHide } = elements || {};
    if (!button || !input || button.dataset.bound === "1") {
      return;
    }

    button.dataset.bound = "1";
    button.addEventListener("click", () => {
      const show = input.type === "password";
      const start = input.selectionStart;
      const end = input.selectionEnd;

      input.type = show ? "text" : "password";
      button.setAttribute("aria-label", show ? "Hide password" : "Show password");
      button.setAttribute("aria-pressed", String(show));
      button.title = show ? "Hide password" : "Show password";

      if (iconShow) {
        iconShow.classList.toggle("hide", show);
      }
      if (iconHide) {
        iconHide.classList.toggle("hide", !show);
      }

      input.focus();
      if (typeof start === "number" && typeof end === "number") {
        try {
          input.setSelectionRange(start, end);
        } catch (_) {
          // Ignore selection errors when switching input type
        }
      }
    });
  }

  CommonAuth.initPasswordToggle = initPasswordToggle;
})();
