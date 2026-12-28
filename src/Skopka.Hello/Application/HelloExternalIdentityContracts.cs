using Skopka.Abstraction.OperationResult;
using Skopka.Identity.ExternalLogins;
using Skopka.Identity.Sessions;
using Skopka.Identity.SignInMethods;

namespace Skopka.Hello;

public static class HelloExternalIdentityErrorCodes
{
    public const string ChallengeRestartRequired =
        "hello.account.external_challenge_restart_required";

    public const string RestartRequired =
        "hello.account.external_mutation_restart_required";
}

public sealed record HelloExternalSignInCommand(
    ExternalLoginKey Login,
    IdentitySessionMetadata SessionMetadata);

public sealed record HelloExternalRegistrationCommand<TProfile>(
    string? UserName,
    string? Email,
    string? Phone,
    TProfile Profile,
    ExternalLoginKey Login,
    IdentitySessionMetadata SessionMetadata)
{
    public HelloRegistrationConsent? RegistrationConsent { get; init; }
}

/// <summary>Optional scoped host policy for offering email alongside an enabled
/// authenticator when adding an external sign-in. Omit to keep TOTP mandatory.
/// Deny privileged accounts. The host must check live permissions for this user.</summary>
public interface IHelloExternalLinkEmailPolicy
{
    Task<bool> IsAllowedAsync(Guid userId, CancellationToken cancellationToken);
}

public sealed record HelloBeginExternalLoginMutationCommand(
    string AccessToken,
    ExternalLoginKey Login,
    string? ClientKey)
{
    /// <summary>Explicit switch during linking only. Null uses the normal step-up policy.</summary>
    public HelloDeliveryChannel? RequestedLinkChannel { get; init; }
}

public sealed record HelloCompleteExternalLoginMutationCommand(
    string AccessToken,
    ExternalLoginKey Login,
    long ExpectedVersion,
    Guid ChallengeId,
    string VerificationCode,
    IdentitySessionMetadata SessionMetadata,
    string? ClientKey = null);

public interface IHelloExternalIdentityApplication<TProfile>
{
    Task<OperationResult<HelloSignIn<TProfile>>> SignInAsync(
        HelloExternalSignInCommand command,
        CancellationToken cancellationToken);

    Task<OperationResult<HelloSignIn<TProfile>>> RegisterAsync(
        HelloExternalRegistrationCommand<TProfile> command,
        CancellationToken cancellationToken);

    Task<OperationResult<SignInMethodSnapshot>> GetSignInMethodsAsync(
        string accessToken,
        CancellationToken cancellationToken);

    Task<OperationResult<HelloStepUpChallenge>> BeginLinkAsync(
        HelloBeginExternalLoginMutationCommand command,
        CancellationToken cancellationToken);

    Task<OperationResult<HelloSignIn<TProfile>>> CompleteLinkAsync(
        HelloCompleteExternalLoginMutationCommand command,
        CancellationToken cancellationToken);

    Task<OperationResult<HelloStepUpChallenge>> BeginUnlinkAsync(
        HelloBeginExternalLoginMutationCommand command,
        CancellationToken cancellationToken);

    Task<OperationResult<HelloSignIn<TProfile>>> CompleteUnlinkAsync(
        HelloCompleteExternalLoginMutationCommand command,
        CancellationToken cancellationToken);
}
