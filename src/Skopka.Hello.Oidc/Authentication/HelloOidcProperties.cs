namespace Skopka.Hello.Oidc;

internal static class HelloOidcProperties
{
    public const string LinkAuthenticatorId = "hello:oidc:link_authenticator_id";
    public const string LinkAuthenticatorExpiry = "hello:oidc:link_authenticator_expiry";
    public const string LinkChannel = "hello:oidc:link_channel";
    public const string Intent = "hello:oidc:intent";
    public const string SiteId = "hello:oidc:site";
    public const string Provider = "hello:oidc:provider";
    public const string ReturnUrl = "hello:oidc:return_url";
    public const string UserId = "hello:oidc:user_id";
    public const string SessionId = "hello:oidc:session_id";
    public const string ChallengeId = "hello:oidc:challenge_id";
    public const string FlowId = "hello:oidc:flow_id";
    public const string Headless = "hello:oidc:headless";
    public const string TotpActionTicket = "hello:oidc:totp_action";

    public const string SignInIntent = "sign_in";
    public const string LinkIntent = "link";
    public const string UnlinkIntent = "unlink";
    public const string TotpIntent = "totp_enrollment";
}
