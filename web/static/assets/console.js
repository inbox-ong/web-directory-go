// Confirmações e passkeys do console. Nenhum script fica no HTML: a política de segurança do navegador bloqueia.
(function () {
    document.addEventListener('submit', function (event) {
        var message = event.target.getAttribute('data-confirm');
        if (message && !window.confirm(message)) {
            event.preventDefault();
        }
    });

    async function post(url, body) {
        const resp = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body });
        const data = await resp.json().catch(function () { return {}; });
        if (!resp.ok) {
            throw new Error(data.error || 'request failed');
        }
        return data;
    }

    function bind(id, errorId, run) {
        const button = document.getElementById(id);
        if (!button) {
            return;
        }
        button.addEventListener('click', async function () {
            const error = document.getElementById(errorId);
            error.hidden = true;
            try {
                await run(button.dataset, error);
            } catch (e) {
                error.textContent = button.dataset.failed;
                error.hidden = false;
            }
        });
    }

    bind('webauthn-login-button', 'webauthn-login-error', async function (data, error) {
        const email = document.getElementById('email').value;
        if (!email) {
            error.textContent = data.required;
            error.hidden = false;
            return;
        }
        const begin = await post(data.begin, JSON.stringify({ email: email }));
        const options = PublicKeyCredential.parseRequestOptionsFromJSON(begin.publicKey);
        const credential = await navigator.credentials.get({ publicKey: options });
        const result = await post(data.finish + '?' + new URLSearchParams({ ceremonyToken: begin.ceremonyToken }), JSON.stringify(credential.toJSON()));
        window.location = result.redirect;
    });

    bind('webauthn-register-button', 'webauthn-register-error', async function (data) {
        const name = window.prompt(data.prompt, '') || '';
        const begin = await post(data.begin, '{}');
        const options = PublicKeyCredential.parseCreationOptionsFromJSON(begin.publicKey);
        const credential = await navigator.credentials.create({ publicKey: options });
        const query = new URLSearchParams({ ceremonyToken: begin.ceremonyToken });
        if (name) {
            query.set('name', name);
        }
        await post(data.finish + '?' + query, JSON.stringify(credential.toJSON()));
        window.location.reload();
    });
})();
