# CHANGELOG

### v1.4.0-optify.5
+   Depend on the Optify `esaml` fork at `v4.6.0-optify.3`. It verifies assertions from IdPs that declare an `InclusiveNamespaces` prefix above the signed element, and it closes a signature bypass through namespace rebinding.

### v1.4.0-optify.4
+   A raise from the `pre_session_create_pipeline` or the state store now keeps the assertion claim: both the request ID on the node and the `duplicate_check` claim. Before, `Samly` released the claim, so a pipeline that signed the user in and then raised let the same response sign in again. `Samly` still releases the claim when the pipeline halts. A pipeline must halt only before it creates a session.

### v1.4.0-optify.3
+   Fetch the Optify `esaml` fork over HTTPS (`github: "Optify-code/esaml"`). Builds no longer need an SSH key to fetch it.

### v1.4.0-optify.2
+   An unsolicited response (no `InResponseTo`) never signs in. Anyone can post their own valid assertion to another user's browser. With `allow_idp_initiated_flow` on, `Samly` sends the browser to `<mount>/auth/signin/<idp_id>` instead, which starts an SP-initiated sign-in at the same IdP. The IdP answers for the user that holds the IdP session. The unsolicited assertion is not claimed, so the duplicate check does not spend it.
+   A second unsolicited response in a row is refused (`access_denied :unsolicited_response`), so an IdP that never sets `InResponseTo` cannot cause a redirect loop.
+   The restart keeps `relay_state` as the target URL when it is in `allowed_target_urls`. With `allowed_target_urls` set to `nil`, only a path on this site is kept. Any other value goes to `/`.
+   Depend on the Optify `esaml` fork at `v4.6.0-optify.2`. It refuses untrusted XML names that are not atoms yet, so unsigned posts cannot fill the atom table.

### v1.4.0-optify.1
+   Add the `config :samly, :duplicate_check` setting. `Samly` calls the configured function after its own checks pass and before the `pre_session_create_pipeline`. It refuses a replayed assertion with HTTP 403. The digest covers only the signed assertion fields. With no setting, `Samly` does not check for replayed assertions.
+   Add the `config :samly, :duplicate_release` setting. `Samly` calls it to release a claim when the `pre_session_create_pipeline` halts or raises, or when the state store raises.
+   SP-initiated sign-in stores the AuthnRequest ID in the session. `Samly` refuses a response whose signed `InResponseTo` differs (`access_denied :invalid_in_response_to`). An accepted SP-initiated response claims its request ID atomically in an ETS table on the node, so a second response to the same ID is refused. It also deletes the stored ID from the session.
    > A sign-in that started before the upgrade has no stored ID. `Samly` refuses its response one time, and the user must sign in again.
+   Add a test: an unsolicited response stays refused while `allow_idp_initiated_flow` is off.
+   Depend on the Optify `esaml` fork at `v4.6.0-optify.1`. The fork refuses unsafe payloads, for example a payload with a DOCTYPE.
+   The sign-out routes answer a payload that `esaml` refuses. A LogoutResponse gets HTTP 403. A LogoutRequest gets a denied LogoutResponse. Before, both routes failed with a server error.

### v1.3.0
+   remove uri double encoding thanks to @DiaanEngelbrecht
+   fix esaml initialization thanks to @bopm
+   check and enforce session expiration thanks to @idyll

### v1.3.0
+   Added dialyzer checks
+   Changed internal function layout to report errors more granularly
+   Verified with updates to esaml dependency
+   Client can refresh the runtime provider config without restarting the app from [bernardd](https://github.com/dropbox/samly/pull/7)

### v1.2.0
+   Metadata can be specified directly in the IdP config rather than requiring a file
+   Bumps dependencies

### v1.1.0
+   Updated minor version due to dependency updates requiring potential language version bumps
+   Removed Inch CI
+   Updated dependencies for project
+   Removed strict required dependency on `sweet_xml`
+   Use updated version of `esaml` to reduce strict requirements on `cowboy`
+   Updated license copyright

### v1.0.0

+   `target_url` query parameter for the sign-in/sign-out requests must be
    `x-www-form-urlencoded`.

+   Redirect URLs are properly encoded.

+   Switched to `report-to` in content security policy.

+   `cache-control` header value updated.

+   Issue: #33 - Content Security Policy
    Enabled `Content-Security-Policy` in the HTTP response.

+   PR: #41 - Config support for nameid format
    `Samly` uses the nameid format from the IdP metadata XML file.
    It is possible now to override this using `nameid_fomat` config setting.
    If this format information is not present in the IdP metadata XML and not
    specified in the config setting, it defaults to `:transient`.
    Thanks to [calvinb](https://github.com/calvinb) for the PR.

+   Uptake `esaml 4.2` bringing in support for encrypted assertions.
    Check [Assertion Encryption](https://github.com/handnot2/esaml#assertion-encryption)
    for supported encryption algorithms. Use this information to enable assertion
    encryption on IdP. Thanks to [tcrossland](https://github.com/tcrossland)
    for the `esaml` PR.

### v0.10.1

+   Issues: #39, #40 - Downcase response header names
    (PR from [calvinb](https://github.com/calvinb))

### v0.10.0

+   Issue: #31 - Support for Cowboy 2.x
    Uptake `esaml` v4.0.0 which includes support for Cowboy 2.x.
    If support for Cowboy 1.x is needed, you need an override with
    `esaml` v3.6.x in your application `mix.exs` file.

+   Issue: #32 - Support for custom State Storage
    Includes support for ETS and Plug Sessions based authenticated SAML
    assertion storage. It is possible to create custom stores by
    implementing `Samly.State.Store`.

+   Issue: #34 - Included filename in error messages
    Include metadata/cert/key filenames when there is an error relevant to
    those files.

### v0.9.3

+   Uptake `esaml` v3.6.0 that includes fixes for schema validation errors.

### v0.9.2

+   PR merged fixing reopened Issue #16 (from @peterox)

### v0.9.1

+   Remove the need for supplying certificate and key files if the requests are
    not signed (Issue #16). Useful during development when the corresponding
    Identity Provider is setup for unsigned requests/responses. Use signing
    for production deployments. The defaults expect signed requests/responses.

### v0.9.0

+   Issue: #12. Support for IDP initiated SSO flow.

+   Original auth request ID when returned in auth response is made available
    in the assertion subject (SP initiated SSO flows). For IDP initiated
    SSO flows, this will be an empty string.

+   Issue: #14. Remove built-in referer check.
    Not specific to `Samly`. It is better handled by the consuming application.

### v0.8.4

+   Shibboleth Single Logout session match related fix. Uptake `esaml v3.3.0`.

### v0.8.3

+   Generates SP metadata XML that passes XSD validation

### v0.8.2

+   Handle namespaces in Identity Provider Metadata XML file

### v0.8.0

+   Added support for multiple Identity Providers. Check issue: #4.
    Instructions for migrating from v0.7.x available in github project wiki.

### v0.7.2

+   Added `use_redirect_for_idp_req` config parameter. By default `Samly` uses HTTP POST when sending requests to IdP. Set this config parameter to `true` if HTTP redirection should be used instead.

### v0.7.1

+   Added config option (`entity_id`). OOTB uses metadata URI as entity ID. Can be specified (`urn` entity ID for example) to override the default.

### v0.7.0

+   Added config options to control if requests and/or responses are signed or not

### v0.6.3

+   Added Inch CI
+   Corresponding doc updates

### v0.6.2

+   Doc updates
+   Config handling changes and corresponding tests

### v0.6.1

+   `target_url` query parameter form url encoded

### v0.6.0

+   Plug Pipeline config `:pre_session_create_pipeline`
+   Computed attributes available in `Samly.Assertion`
+   Updates to `Samly.Provider` `base_url` config handling
