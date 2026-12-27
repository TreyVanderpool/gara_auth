(() => {
  "use strict";

  const CommonAuth = (window.CommonAuth = window.CommonAuth || {});

  /**
   * Sends credentials to the shared auth JSON login endpoint using header metadata.
   * @param {{ userid: string, password: string, appUUID: string, app?: string, redirecturl?: string }} params
   * @returns {Promise<{ ok: boolean, status: number, data: Record<string, any> }>}
   */
  async function submitLoginRequest({ userid, password, appUUID, app, redirecturl }) {
    const endpoint = new URL("api/login", document.baseURI).toString();
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "X-App-UUID": appUUID,
    };
    if (app) {
      headers["X-App-Name"] = app;
    }
    if (redirecturl) {
      headers["X-Redirect-URL"] = redirecturl;
    }

    const response = await fetch(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify({
        userid,
        password,
      }),
    });

    const data = await response.json().catch(() => ({}));
    return {
      ok: response.ok && Boolean(data.ok),
      status: response.status,
      data,
    };
  }

  CommonAuth.submitLoginRequest = submitLoginRequest;
})();
