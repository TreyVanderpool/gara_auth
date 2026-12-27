(() => {
  "use strict";

  const CommonAuth = (window.CommonAuth = window.CommonAuth || {});

  const form = document.getElementById("login_form");
  const userInput = document.getElementById("userid");
  const passInput = document.getElementById("password");
  const userBox = document.getElementById("userid_box");
  const passBox = document.getElementById("password_box");
  const loginButton = document.getElementById("login_button");
  const loginSpinner = document.getElementById("login_spinner");
  const togglePasswordButton = document.getElementById("toggle_password");
  const togglePasswordIconShow = document.getElementById("toggle_password_icon_show");
  const togglePasswordIconHide = document.getElementById("toggle_password_icon_hide");
  const errorBox = document.getElementById("error_box");
  const successBox = document.getElementById("success_box");
  const appUUIDInput = document.getElementById("app_uuid");
  const redirectInput = document.getElementById("redirecturl");
  const appInput = document.getElementById("app");

  let submitting = false;

  function showError(message) {
    if (!errorBox) {
      return;
    }
    errorBox.textContent = message;
    errorBox.classList.remove("hide");
    if (successBox) {
      successBox.classList.add("hide");
    }
  }

  function clearError() {
    if (errorBox) {
      errorBox.textContent = "";
      errorBox.classList.add("hide");
    }
    if (userBox) {
      userBox.classList.remove("input_error");
    }
    if (passBox) {
      passBox.classList.remove("input_error");
    }
  }

  function setLoading(isLoading) {
    submitting = isLoading;
    if (loginSpinner) {
      loginSpinner.classList.toggle("hide", !isLoading);
    }
    updateButtonState();
  }

  function updateButtonState() {
    if (!loginButton || !userInput || !passInput) {
      return;
    }
    const hasUser = userInput.value.trim().length > 0;
    const hasPass = passInput.value.length > 0;
    loginButton.disabled = submitting || !(hasUser && hasPass);
  }

  async function submitLogin() {
    if (submitting || !userInput || !passInput) {
      return;
    }

    clearError();

    const userid = userInput.value.trim();
    const password = passInput.value;
    const appUUID = appUUIDInput ? appUUIDInput.value.trim() : "";
    const redirecturl = redirectInput ? redirectInput.value.trim() : "";
    const app = appInput ? appInput.value.trim() : "";

    if (!appUUID) {
      showError("Application UUID header is required.");
      return;
    }

    if (!userid) {
      if (userBox) {
        userBox.classList.add("input_error");
      }
      showError("Please enter a user name.");
      userInput.focus();
      return;
    }

    if (!password) {
      if (passBox) {
        passBox.classList.add("input_error");
      }
      showError("Please enter a password.");
      passInput.focus();
      return;
    }

    setLoading(true);
    try {
      const result = await CommonAuth.submitLoginRequest({
        userid,
        password,
        appUUID,
        app,
        redirecturl,
      });

      const data = result.data || {};
      if (!result.ok) {
        showError(data.error || `Sign on failed (status ${result.status}).`);
        setLoading(false);
        return;
      }

      if (data.redirecturl) {
        window.location.assign(data.redirecturl);
        return;
      }

      setLoading(false);
      if (successBox) {
        const appPart = data.app ? ` for ${data.app}` : "";
        successBox.textContent = `Signed on as ${data.user}${appPart}. Token expires at ${data.expires_at}.`;
        successBox.classList.remove("hide");
      }
    } catch (err) {
      showError(`Unable to complete sign on: ${err.message}`);
      setLoading(false);
    }
  }

  function KeyUp(event) {
    if (event && event.key === "Enter") {
      event.preventDefault();
      if (event.target === userInput && passInput && passInput.value.length === 0) {
        passInput.focus();
        return;
      }
      if (!loginButton || !loginButton.disabled) {
        submitLogin();
      }
      return;
    }

    if (userBox && userInput && userInput.value.trim().length > 0) {
      userBox.classList.remove("input_error");
    }
    if (passBox && passInput && passInput.value.length > 0) {
      passBox.classList.remove("input_error");
    }
    updateButtonState();
  }

  // Expose KeyUp globally for inline onkeyup="KeyUp(event)" handlers
  window.KeyUp = KeyUp;

  if (form) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      submitLogin();
    });
  }

  if (userInput) {
    userInput.addEventListener("input", updateButtonState);
    userInput.addEventListener("change", updateButtonState);
  }

  if (passInput) {
    passInput.addEventListener("input", updateButtonState);
    passInput.addEventListener("change", updateButtonState);
  }

  if (typeof CommonAuth.initPasswordToggle === "function") {
    CommonAuth.initPasswordToggle({
      button: togglePasswordButton,
      input: passInput,
      iconShow: togglePasswordIconShow,
      iconHide: togglePasswordIconHide,
    });
  }

  updateButtonState();
})();
