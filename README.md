# Skopka.Hello

The current administration UI uses [Skopka.Abstraction.Feedback.Web 0.3.2](docs/administration.md#operation-feedback).

**0.33.1** is distributed under the [MIT License](https://github.com/skopka/hello/blob/v0.33.1/LICENSE). Include the copyright and permission notice when redistributing the code. Earlier releases retain their original licenses.

Use Skopka.Identity 0.19.3 and Skopka.Abstraction.OperationResult 0.3.2. Third-party components retain their own licenses. The OIDC and authorization server adapters require Microsoft.Bcl.Cryptography 10.0.16. Existing sessions and token formats remain compatible. Use .NET SDK 10.0.116 or a compatible .NET 10 SDK and runtime 10.0.16 or later in the 10.0 line.

[![CI](https://github.com/skopka/hello/actions/workflows/ci.yml/badge.svg)](https://github.com/skopka/hello/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/skopka/hello/blob/v0.33.1/LICENSE)

Skopka.Hello is an open-source ASP.NET Core host layer for
[Skopka.Identity](https://github.com/skopka/identity). It supplies HTTP
contracts, secure browser token transport, Razor account UI, external OIDC
provider integration, host composition and policy-separated administration.
Identity users, credentials, roles, external logins,
verification and refresh-session state stay in Skopka.Identity.

## Documentation

Version `0.32.0` lets [one phone number belong to one account per site](docs/public-sites.md#one-number-on-several-sites)
through `HelloSiteOptions.PhoneScope` (Skopka.Identity 0.19.1), and Admin role
member lists and role badge filters are answered and counted in the database.

Version `0.31.0` adds [delegated phone verification](docs/host-sms.md#delegated-phone-verification):
a signed-in actor proves possession of a number that may already belong to another
account, and the host links that account or registers a new one.

Version `0.30.0`: every Hello UI and Admin form submission ends with a redirect
to a GET, so refresh and Back never resubmit it; errors, non-secret input and
the current step survive refresh, and a repeated Admin confirmation ends like
the first one, returning to the dialog it started from. See
[form submissions](docs/form-submissions.md). Admin adds host-declared user
badges with list filters and role member management on the Roles page; see
[administration](docs/administration.md#user-badges-and-filters).

Version `0.29.1`: access-link setup now uses the standard Hello form styles and localized
retry guidance. Refresh no longer resubmits the form; expired or replaced
authenticator setup can be restarted. See [access links](docs/access-links.md).

Documentation: [product overview](https://products.skopka.ru/en/hello/index.html) · [English guide](https://products.skopka.ru/guides/en/hello.html) · [Руководство на русском](https://products.skopka.ru/guides/ru/hello.html) · [API reference](https://products.skopka.ru/api/hello/index.html). Repository guides cover version `0.33.1`. The documentation site is updated separately.

Version `0.25.0` adds optional hints under host-defined account profile
fields; see [customization](docs/customization.md). It also adds
step-up-protected management of OAuth clients; see the
[authorization-server guide](docs/authorization-server.md).

Version `0.25.1` fixes Admin client localization and the empty validation summary. Custom UI localization dictionaries must place translation keys under `texts`; unknown or duplicate root properties are rejected at startup.

Version `0.25.2` requires fresh primary authentication before authenticator enrollment reveals its secret or QR code. API clients must provide a password or proof at enrollment and the returned enrollment ticket at confirmation; see [security](docs/security.md).

Version `0.27.0` adds optional [native app sign-in](docs/native-app-sign-in.md), compact authorization-client administration, and a replaceable [email transport](docs/email-transport.md).

For host-issued setup and recovery links, see [access links](docs/access-links.md).
Trusted host SMS, delegated phone registration and delegated phone verification
are described in [host SMS](docs/host-sms.md).

Version `0.28.0` adds host-required second-factor sign-in, host-defined phone
registration fields, verified phone binding and guarded administrator authenticator
reset. See [mandatory second factor](docs/mandatory-second-factor.md),
[phone registration and binding](docs/phone-binding.md), and the
[upgrade guide from 0.25.1](docs/upgrade-0.28.0.md).
Version `0.28.0` requires Skopka.Identity `0.17.0`.

Version `0.28.1` prepares the Razor password and phone second-factor step
before redirecting to its input or enrollment screen and preserves it across
page reloads. Hosts can configure a local post-logout destination through
`SkopkaHelloUiOptions.PostLogoutRedirectPath`; the default behavior is unchanged.

Version `0.28.2` removes direct `PUT /account/phone` and the
Razor phone-edit form. Additions and replacements require a code sent to the
new number. `Account.PhoneBindingEnabled` (default `true`) enables this flow
independently of `Account.Phone`, including `ReadOnly`. See the
[phone-binding migration and configuration](docs/phone-binding.md).

Version `0.28.3` adds Cancel to the phone-code step and
returns successful binding to the phone section with a one-time confirmation.

Version `0.28.4` gives the account phone-binding button its own localization key, `PhoneBinding.RequestCode` (Send code / Получить код), independent of the sign-in label. See [phone binding](docs/phone-binding.md) for customization.

Version `0.29.0` requires Skopka.Identity `0.18.0` and adds
[multiple public sites and account admission](docs/public-sites.md),
[per-account editing](docs/account-policy.md),
[mandatory host onboarding](docs/registration-continuation.md),
[host-issued access links](docs/access-links.md), and
[host SMS and delegated phone registration](docs/host-sms.md).

The [host policy example](samples/Skopka.Hello.HostPolicies/README.md)
shows the integration contracts.

The current `0.29.0` vertical slice contains:

- atomic password registration;
- passwordless SMS sign-in and atomic registration by verified phone;
- automatic email, phone or user-name password login without user
  enumeration;
- authorization-code OIDC sign-in with PKCE through configured external providers;
- optional first-party OAuth/OIDC authorization server for pre-registered
  native and BFF clients with mandatory PKCE, per-client audiences, reference
  or signed-JWT access tokens and rotating reference refresh tokens;
- atomic external registration without email-based account auto-linking;
- same-origin browser/SPA OIDC APIs for sign-in, registration and one-use
  link/unlink flows without exposing provider tokens or subjects;
- configurable confirmed-email, confirmed-phone or RFC 6238 authenticator
  step-up for sensitive account and administrative actions;
- optional TOTP-approved cross-device sign-in with a separate new-device
  session, local QR generation and persistent single-use requests;
- enumeration-safe email/phone confirmation and password-reset requests;
- bounded pre-lookup queuing with persistent client/target admission limits
  for anonymous account messages;
- purpose-bound email confirmation, phone confirmation and password-reset
  action tokens;
- password changes protected by a one-time code sent through the configured
  confirmed-contact channel;
- channel-aware account-message provider routing and optional bounded
  background SMTP email delivery;
- host-overridable English/Russian account-message dictionaries and a replaceable email transport;
- short-lived JWT access tokens in JSON with versioned signing-key overlap;
- rotating refresh tokens in `Secure`, `HttpOnly` cookies;
- antiforgery protection for refresh and cookie logout;
- account and active-session endpoints protected by bearer authentication;
- optimistic-concurrency self-service for user name, email, phone and the
  host-defined generic profile;
- OTP-protected password setup/removal and account deletion with full session
  revocation and last-sign-in-method protection;
- Razor registration, login, account and active-session pages;
- Razor external registration and sign-in-method management pages;
- host-selectable Razor page groups, including a login-only mode;
- startup-configurable self-registration and Razor UI route prefix;
- online validation and transparent rotation for the protected UI session;
- bounded administrative user search with host-controlled profile projection;
- live role-backed read/manage/delete policies and OTP-protected block,
  unblock, soft-delete, restore and session-revocation actions;
- bounded role search, named protection levels and OTP-protected role CRUD;
- separately delegated, per-role constrained membership administration;
- Razor user/role administration pages and explicit first-administrator
  bootstrap;
- PostgreSQL persistence and packaged Skopka.Identity migrations;
- persistent versioned account/client rate limiting with bounded pruning;
- PostgreSQL-backed restart-safe account-message delivery and audit outbox in
  the ready Server;
- shared `OperationResult` application operations mapped to either RFC 9457
  `ProblemDetails` or Razor validation;
- CSS custom-property theming with optional built-in styles;
- a read-only Docker volume hook for host-provided custom CSS;
- a ready-to-run server, sample host, Docker image and Testcontainers coverage.

The sample host includes a small framework-free
[same-origin SPA reference client](samples/Skopka.Hello.Sample/README.md). It
keeps the bearer token in memory, completes OIDC navigation through an isolated
popup and demonstrates external registration plus OTP-protected link/unlink.
The same client is covered by real Chromium tests.

## Packages

| Project | Responsibility |
| --- | --- |
| `Skopka.Hello` | Facade, shared application operations, secure cookie transport and host contracts |
| `Skopka.Hello.Endpoints` | Minimal API routes, HTTP DTOs and ProblemDetails |
| `Skopka.Hello.UI` | Razor registration/login/account/session pages and theming |
| `Skopka.Hello.Oidc` | Maintained external OIDC provider adapter and validated browser flow |
| `Skopka.Hello.AuthorizationServer` | Optional OpenIddict authorization server bound to Identity logical sessions |
| `Skopka.Hello.Admin` | Policy-authorized user/role administration API/UI and safe profile projection |
| `Skopka.Hello.Server` | Executable PostgreSQL host and Docker image |

## API

| Method | Path | Authentication |
| --- | --- | --- |
| `POST` | `/auth/register` | Anonymous, when self-registration is enabled |
| `POST` | `/auth/login` | Anonymous |
| `POST` | `/auth/phone/request` | Anonymous; returns the same 202 shape for registered and unknown numbers when phone OTP is enabled |
| `POST` | `/auth/phone/verify` | Anonymous; returns a session or protected registration token |
| `POST` | `/auth/phone/register` | Anonymous; registration token, profile and legal consent, when self-registration is enabled |
| `POST` | `/auth/cross-device` | Anonymous, when cross-device sign-in is enabled |
| `GET` | `/auth/cross-device/{deviceCode}/status` | New-device verifier cookie |
| `POST` | `/auth/cross-device/{deviceCode}/complete` | New-device verifier cookie |
| `GET` | `/connect/authorize` | Browser SSO; authorization code + PKCE when enabled |
| `POST` | `/connect/token` | Authorization-code or refresh-token grant when enabled |
| `GET` | `/auth/antiforgery` | Bearer; issues identity-bound CSRF cookies |
| `GET` | `/auth/external/providers` | Anonymous |
| `GET` | `/auth/external/{providerId}/challenge` | Anonymous browser navigation |
| `GET` | `/auth/external/{providerId}/link-challenge` | One-use link-request cookie |
| `POST` | `/auth/external/complete` | External-flow cookie + CSRF header; Bearer when linking |
| `GET` | `/auth/external/registration` | Pending external-flow cookie, when self-registration is enabled |
| `POST` | `/auth/external/registration` | Pending external-flow cookie + CSRF header, when self-registration is enabled |
| `DELETE` | `/auth/external/flow` | External-flow cookie + CSRF header |
| `POST` | `/auth/refresh` | Refresh cookie + CSRF header |
| `POST` | `/auth/logout` | Refresh cookie + CSRF header |
| `POST` | `/auth/logout-all` | Bearer |
| `POST` | `/auth/password-reset/request` | Anonymous |
| `POST` | `/auth/password-reset/confirm` | Anonymous action token |
| `POST` | `/auth/email-confirmation/request` | Anonymous |
| `POST` | `/auth/email-confirmation/confirm` | Anonymous action token |
| `POST` | `/auth/phone-confirmation/request` | Anonymous |
| `POST` | `/auth/phone-confirmation/confirm` | Anonymous action token |
| `GET` | `/account/me` | Bearer |
| `PUT` | `/account/user-name` | Bearer |
| `PUT` | `/account/email` | Bearer |
| `POST` | `/account/phone/binding` | Bearer; sends a code to the new phone when phone OTP is enabled |
| `POST` | `/account/phone/binding/complete` | Bearer + protected ticket + SMS code |
| `PUT` | `/account/profile` | Bearer |
| `GET` | `/account/sessions` | Bearer |
| `GET` | `/account/cross-device/{deviceCode}` | Bearer, when cross-device sign-in is enabled |
| `POST` | `/account/cross-device/{deviceCode}/challenge` | Bearer; starts TOTP step-up |
| `POST` | `/account/cross-device/{deviceCode}/approve` | Bearer + current TOTP |
| `POST` | `/account/cross-device/{deviceCode}/deny` | Bearer |
| `GET` | `/account/external-logins` | Bearer |
| `POST` | `/account/external-logins/{providerId}/link` | Bearer + CSRF header; creates browser preflight |
| `POST` | `/account/external-logins/link/challenge` | Bearer + pending-flow cookie + CSRF header |
| `PUT` | `/account/external-logins/link` | Bearer + pending-flow cookie + CSRF header + one-time code |
| `POST` | `/account/external-logins/{providerId}/unlink/challenge` | Bearer + CSRF header |
| `DELETE` | `/account/external-logins/unlink` | Bearer + pending-flow cookie + CSRF header + one-time code |
| `DELETE` | `/account/sessions/{sessionId}` | Bearer |
| `GET` | `/account/authenticator` | Bearer |
| `POST` | `/account/authenticator/enrollment` | Bearer + password or fresh proof; returns secret, QR and enrollment ticket |
| `POST` | `/account/authenticator/enrollment/confirm` | Bearer + enrollment ticket and current TOTP code; returns recovery codes once |
| `POST` | `/account/authenticator/remove/challenge` | Bearer |
| `DELETE` | `/account/authenticator` | Bearer + TOTP or recovery code |
| `POST` | `/account/password/change/challenge` | Bearer |
| `POST` | `/account/password/change` | Bearer + one-time code |
| `POST` | `/account/password/set/challenge` | Bearer |
| `PUT` | `/account/password` | Bearer + one-time code |
| `POST` | `/account/password/remove/challenge` | Bearer |
| `DELETE` | `/account/password` | Bearer + one-time code |
| `POST` | `/account/delete/challenge` | Bearer |
| `DELETE` | `/account` | Bearer + one-time code |
| `GET` | `/admin/users` | Bearer + current read or role-assignment membership |
| `POST` | `/admin/users/{userId}/actions/{action}/challenge` | Bearer + current manage/delete-role membership |
| `POST` | `/admin/users/{userId}/actions/{action}` | Bearer + current manage/delete-role membership + one-time code |
| `GET` | `/admin/roles` | Bearer + current read or role-assignment membership |
| `GET` | `/admin/users/{userId}/roles` | Bearer + current read or role-assignment membership |
| `POST` | `/admin/roles/actions/{action}/challenge` | Bearer + current delete-role membership for CRUD, or role-assignment membership for assign/remove |
| `POST` | `/admin/roles/actions/{action}` | Same live role policy + one-time code |

When `SkopkaHelloOptions.SelfRegistrationEnabled` is false, password, phone and
external self-registration operations return the shared
`hello.registration.disabled` result and the built-in registration API and UI
routes are not mapped. Existing password and external sign-in, recovery and
account linking remain available. Password registration calls
`IIdentityRegistrationService<TProfile>.RegisterPasswordAsync`; it is never
implemented as separate user creation and password mutation. Login calls
`IPasswordAuthenticationService<TProfile>`, then creates a session through
`IIdentitySessionService<TProfile>`.

Phone OTP accepts strict E.164 by default. Set `SkopkaHelloOptions.DefaultPhoneRegion = "RU"` to also accept Russian national numbers: 10 ASCII digits or 11 starting with 7 or 8 become `+7…`. Spaces, parentheses and hyphens are removed for recognized input, including explicitly international numbers. Other regions are not supported; malformed numbers and extensions are left for Identity validation. RU parsing applies to phone OTP requests, new registration and account-change values, explicit phone password login, and new phone-confirmation requests.

For example, add these settings to the host’s existing service registrations:

```csharp
var identity = builder.Services.AddSkopkaHello<MyProfile>(options =>
{
    options.PhoneOtpEnabled = true;
    options.DefaultPhoneRegion = "RU";
});
```

Locale remains hidden by default. To show it, set `options.Registration.Locale = HelloUiRegistrationFieldMode.Optional` in the existing `AddSkopkaHelloUi` options; use `Required` when the visitor must provide it.

Country restrictions are independent from RU parsing. To accept only +7, configure the Identity builder returned by `AddSkopkaHello`:

```csharp
identity.ConfigurePhoneOtp(options => options.AllowedCountryCodes = ["+7"]);
```

Leave the list empty to permit other international codes. API errors use `identity.phone.invalid_format` and `identity.phone.country_not_allowed`. With phone OTP, a default region, or an allowlist enabled, new phone values in registration and account changes use the shared Identity policy. Changed numbers remain unconfirmed; complete phone confirmation before using OTP to sign in to the existing account. Existing stored numbers are not migrated; correct incorrectly stored numbers separately. Explicit phone password login and new confirmation requests use RU parsing, while automatic password login and previously issued proof/token bindings are unchanged. API phone error messages use the request localization feature when present, otherwise the highest-quality supported ru/en Accept-Language preference, then CurrentUICulture.

On the phone registration step `UiOptions.Registration.Locale` controls `Phone_Locale` just as on registration: hidden by default (the server uses the request culture), optional, or required. Legal controls use `.hello-legal-consents`, `.hello-legal-consent` and `.hello-legal-consent-error`; checkbox IDs remain `Phone_AcceptTermsOfService` and `Phone_AcceptPrivacyPolicy`. Hosts can remove CSS that hid the locale and restyled nested consent labels, and JavaScript that filled the locale or normalized Russian numbers for OTP. Existing hosts that relied on the locale field being visible should set it to Optional or Required; normalization remains opt-in.

`PhoneOtpEnabled` maps the three phone routes and adds the phone flow to the
Razor login page. `PasswordSignInEnabled = false` removes password registration,
login, reset and account password routes while leaving external OIDC available.
Phone request responses never reveal whether a number belongs to an account;
the code is sent through `HelloDeliveryChannel.Sms`. See the
[SQLite Blazor sample](samples/Skopka.Hello.PhoneSqliteBlazor/README.md) and
[security guidance](docs/security.md#phone-otp-sign-in).

The optional [cross-device sign-in flow](docs/cross-device-sign-in.md) also
creates the approved browser's independent session through the same session
service and cookie manager. It is disabled unless the host explicitly calls
`AddCrossDeviceSignIn`.

## Browser UI

The ready server uses `/hello` as its default UI route prefix. Hosts can set
`SkopkaHelloOptions.UiPathPrefix` while calling `AddSkopkaHello<TProfile>`;
every Razor route, internal OIDC redirect and account-message action link is
then derived from that value. API routes and the provider callback
`/signin-skopka-oidc/{provider}` remain root-relative. The prefix must be a
non-empty absolute path other than `/`.

Hosts that only need the packaged sign-in page can select it when registering
the UI:

```csharp
services.AddSkopkaHelloUi<Profile, ProfileFactory>(options =>
{
    options.EnabledPages = HelloUiPages.Login;
    options.AuthenticatedRedirectPath = "/admin";
});
```

`EnabledPages` defaults to `HelloUiPages.All`. Disabled Razor pages remain in
the package assembly, but receive no HTTP route and return 404. Sessions and
account-security groups require Account; ExternalIdentity also requires
Account. Every enabled group requires Login. When self-registration is
disabled through `SkopkaHelloOptions`, registration routes remain absent even
if `HelloUiPages.Registration` is selected. A login-only configuration must set
`AuthenticatedRedirectPath` to a local absolute path; a valid local
`ReturnUrl` still takes priority after sign-in.

To return to the host's home page after explicit sign-out, set
`options.PostLogoutRedirectPath = "/"` in the existing `AddSkopkaHelloUi`
callback. This also applies to sign-out from all sessions and revoking the
current session. The default `null` preserves the Login page or saved-account
chooser; an explicit path takes priority over that chooser. Only a local
absolute path is accepted, without a query, fragment, escaping or dot segments.
Request-supplied return URLs cannot override this setting. The ready Server
reads `SkopkaHello:Ui:PostLogoutRedirectPath`.

Hosts can opt in to device-local account switching:

```csharp
services.AddSkopkaHelloUi<Profile, ProfileFactory>(options =>
{
    options.AccountSwitching.Enabled = true;
});
```

Hello keeps at most five accounts by default in an encrypted, authenticated,
secure and HTTP-only cookie. Refresh tokens are never exposed to page markup
or browser storage. Switching refreshes and rotates the selected logical
session; adding an account clears only the current browser authentication
ticket without revoking the saved session. Set
`HelloAuthorizationServerOptions.AccountSelectionEnabled` when the host also
wants the authorization endpoint to support the standard
`prompt=select_account` interaction. If the UI uses a non-default route
prefix, set `AccountSelectionPath` to its accounts route. Both switches are
disabled by default.

Built-in password and external registration fields can independently be
`Hidden`, `Optional` or `Required` through `options.Registration`. Display
name is required by default, email/user name/phone are optional, and the
profile locale is hidden. Hidden values are also discarded from crafted form
posts. See [UI customization](docs/customization.md#registration-fields) for
email-only, phone-only and user-name-only configurations.

The optional UI localizer ships English and Russian catalogs without changing
route paths:

```csharp
services.AddSkopkaHelloUi<Profile, ProfileFactory>(options =>
{
    options.ApplicationHomeUrl = "https://app.example.com/";
    options.ApplicationHomeLinkOnLoginEnabled = false;
    options.LayoutPath = "/Pages/Shared/_Layout.cshtml";
    options.NoticeText =
        "Test environment: data may be removed without notice.";
    options.TermsOfServiceUrl = "/terms";
    options.PrivacyPolicyUrl = "https://legal.example.com/privacy";
    options.Localization.Enabled = true;
    options.Localization.DefaultCulture = "ru";
    options.Localization.UseAcceptLanguageHeader = false;
    options.Localization.RemoveCulture("en");
    options.Localization.AddDictionaryFile(
        "ru",
        "Localization/skopka-hello.ru.override.json");
});
```

`ApplicationHomeUrl` adds a localized "Return to application" link to the
packaged header. It accepts a safe local absolute path or an absolute HTTPS URL
without credentials, query or fragment; leave it unset when the identity UI is
the application itself. Set `ApplicationHomeLinkOnLoginEnabled` to `false`
when the application requires authentication, so the login page does not offer
a return link that can only start the same login flow again. Other Hello pages
keep the application link. The ready Server reads both values from
`SkopkaHello:Ui`.

`NoticeText` renders a host-owned message above the content of every packaged
Hello page. Null, empty and whitespace-only values preserve the existing
markup. Razor HTML-encodes the value, and host CSS can target `.hello-notice`.
The ready Server reads `SkopkaHello:Ui:NoticeText`.

`LayoutPath` places both Hello and Admin Razor page bodies inside a compiled
host layout. Null preserves the packaged shells. Host layouts own the document
title, navigation, footer, notices and resource links; use
`HelloUiDefaults.BuiltInStylesheetPath` for the public `hello.css` URL and keep
sections that package pages do not declare optional.

`TermsOfServiceUrl` and `PrivacyPolicyUrl` add localized links to the packaged
footer and a separate required consent checkbox for each configured document
on both password and external registration forms. The same application policy
also requires `acceptTermsOfService` and/or `acceptPrivacyPolicy` on headless
registration requests, so `/auth/register` cannot bypass the UI rule. Hello
captures the accepted flags with a server timestamp and exposes the evidence
to `IHelloUiProfileFactory.Create`; hosts can persist it atomically in their
profile. `IHelloRegistrationConsentProfileEnricher<TProfile>` provides the same
trusted overwrite point for API-bound profiles. The host still owns document
content, revisions and retention. Each URL accepts the same safe local absolute
path or absolute HTTPS shape as `ApplicationHomeUrl`.

The footer selector persists the supported culture in a secure preference
cookie and is omitted when only one culture remains. Use `RemoveCulture` or
`SetSupportedCultures` for a single-language host. Even with localization
disabled, Hello applies `DefaultCulture` to its Razor requests and emits the
matching `Content-Language`, so the document `lang` never depends on the
machine culture. Custom JSON files can add a culture or partially override
stable text keys; details are in
[UI localization](docs/customization.md#ui-localization).

Authenticator support is opt-in for a custom host at both composition layers:

```csharp
var identity = services.AddSkopkaHello<Profile>(options =>
{
    options.Totp.Enabled = true;
    options.Totp.Issuer = "IqZone XYZ";
});

identity.UseDataProtectionTotp();

services.AddSkopkaHelloDelivery(options =>
{
    options.VerificationChannel = HelloDeliveryChannel.Email;
    options.RequireTotpWhenEnabled = true;
});
```

The factor uses the standard authenticator-app profile (Base32 secret,
HMAC-SHA1, six digits, 30 seconds), accepts one adjacent clock step, rejects
counter replay and includes one-use recovery codes. When
`RequireTotpWhenEnabled` is true, TOTP replaces confirmed-contact delivery for
users who have enabled it; other users retain the configured email/SMS flow.
Enrollment, recovery-code display and confirmed removal live on
`/hello/account/security`. Removing one’s own factor and resetting another
user’s factor from admin both require step-up and revoke the affected sessions.

In 0.33.0, an embedded host can register a scoped
[`IHelloExternalLinkEmailPolicy`](docs/getting-started.md#choose-how-to-confirm-an-external-link)
to offer confirmed local email alongside TOTP for external linking only.
Without this policy the existing TOTP requirement applies unchanged.
Keep privileged users on TOTP.

With the default prefix, the ready server exposes:

| Path | Purpose |
| --- | --- |
| `/hello/register` | Atomic password registration |
| `/hello/login` | Password login |
| `/hello/external/complete` | Explicit POST completion after a validated provider callback |
| `/hello/external/register` | Atomic registration using a pending validated external identity |
| `/hello/forgot-password` | Request a password-reset link |
| `/hello/reset-password` | Apply a password-reset token |
| `/hello/resend-confirmation` | Request an email-confirmation link |
| `/hello/confirm-email` | Confirm email through an automatic antiforgery POST with a manual fallback |
| `/hello/resend-phone-confirmation` | Request a phone-confirmation SMS |
| `/hello/confirm-phone` | Confirm a phone after an explicit POST |
| `/hello/account` | Current account summary |
| `/hello/account/sessions` | List and revoke active sessions |
| `/hello/account/change-password` | Change password after the configured step-up |
| `/hello/account/security` | Manage password, authenticator and account deletion after step-up |
| `/hello/account/external-logins` | Link and unlink external providers after the configured step-up |
| `/hello/admin/users` | Search and administer users after current role-policy authorization |
| `/hello/admin/roles` | Search and administer roles after current role-policy authorization |
| `/hello/culture` | Antiforgery-protected UI culture selection when localization is enabled |

Account and credential API and Razor handlers share
`IHelloIdentityApplication<TProfile>`;
external flows use the parallel `IHelloExternalIdentityApplication<TProfile>`
through the OIDC adapter. The UI uses an encrypted `HttpOnly` authentication
cookie, keeps the refresh token in its separate `HttpOnly` cookie, validates the
access token online and rotates the refresh session after access-token expiry.

External provider redirects use ASP.NET Core's maintained OpenID Connect handler
with authorization code, PKCE, state, nonce and normal token validation. Only
the configured provider id and validated `sub` reach Skopka.Identity. A matching
email never links accounts. Link and unlink rotate the security stamp, revoke
the old sessions and issue a fresh session to the current browser. Protected
flow ids make terminal external submissions one-use; the ready Server persists
that replay guard through its HMAC-backed rate limiter.

See [getting started](https://github.com/skopka/hello/blob/main/docs/getting-started.md)
for configuration and requests,
[administration](https://github.com/skopka/hello/blob/main/docs/administration.md)
for policy, projection and bootstrap,
[architecture](https://github.com/skopka/hello/blob/main/docs/architecture.md)
for boundaries and
[authorization server](https://github.com/skopka/hello/blob/main/docs/authorization-server.md)
for native/BFF OAuth configuration and limits,
[mail OIDC integration](https://github.com/skopka/hello/blob/main/docs/mail-oidc-integration.md)
for Roundcube and Stalwart interoperability,
[customization](https://github.com/skopka/hello/blob/main/docs/customization.md)
for custom CSS volumes, and
[security](https://github.com/skopka/hello/blob/main/docs/security.md) before
deploying. Coordinated package publication is documented in
[releasing](https://github.com/skopka/hello/blob/main/docs/releasing.md).

## Build and test

Restore the published Skopka.Identity packages from NuGet:

```powershell
dotnet restore .\Skopka.Hello.slnx --configfile .\NuGet.Config
dotnet build .\Skopka.Hello.slnx -c Release --no-restore
dotnet test .\tests\Skopka.Hello.Tests -c Release --no-build
dotnet test .\tests\Skopka.Hello.IntegrationTests -c Release --no-build
```

The integration project requires a running Docker Engine and starts an isolated
PostgreSQL container.

## License and security

Licensed under the
[MIT License](https://github.com/skopka/hello/blob/v0.33.1/LICENSE). The
software is provided on an “AS IS” basis, without warranties or conditions of
any kind.

Do not report vulnerabilities in public issues. Follow
[SECURITY.md](https://github.com/skopka/hello/blob/main/SECURITY.md).
