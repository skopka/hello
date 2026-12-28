using Skopka.Abstraction.OperationResult;
using Skopka.Identity.Errors;
using Skopka.Identity.ExternalLogins;
using Skopka.Identity.Registration;
using Skopka.Identity.Sessions;
using Skopka.Identity.SignInMethods;
using Skopka.Identity.StepUp;
using Skopka.Identity.StepUp.Commands;
using Skopka.Identity.Users;
using Skopka.Identity.Users.Commands;
using Skopka.Identity.Verification;

namespace Skopka.Hello;

internal sealed class HelloExternalIdentityApplication<TProfile>(
    IExternalLoginService<TProfile> externalLogins,
    IIdentityRegistrationService<TProfile> registration,
    IIdentitySessionService<TProfile> sessions,
    IIdentitySignInMethodQueryService<TProfile> signInMethods,
    IIdentityStepUpService<TProfile> stepUp,
    IIdentityVerificationService<TProfile> verification,
    IHelloAccountMessageSender messageSender,
    HelloDeliveryOptions deliveryOptions,
    SkopkaHelloOptions options,
    HelloPhoneInputPolicy phoneInputPolicy,
    HelloRegistrationAdmission<TProfile>? registrationAdmission = null,
    IEnumerable<IHelloAccessTokenValidator<TProfile>>?
        accessTokenValidators = null,
    HelloStepUpMethodResolver<TProfile>? stepUpMethodResolver = null,
    IHelloRegistrationConsentPolicy? registrationConsentPolicy = null,
    IHelloRegistrationConsentProfileEnricher<TProfile>?
        registrationConsentProfileEnricher = null,
    IHelloRegistrationContinuation<TProfile>? registrationContinuation = null,
    IHelloSiteContext? siteContext = null)
    : IHelloExternalIdentityApplication<TProfile>
{
    private readonly HelloStepUpMethodResolver<TProfile> stepUpMethods =
        stepUpMethodResolver
        ?? new HelloStepUpMethodResolver<TProfile>(
            deliveryOptions,
            messageSender);

    private readonly IHelloRegistrationConsentPolicy registrationConsent =
        registrationConsentPolicy
        ?? new HelloRegistrationConsentPolicy(options, []);

    public async Task<OperationResult<HelloSignIn<TProfile>>> SignInAsync(
        HelloExternalSignInCommand command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);

        if (!HelloSiteAccess.Allows(siteContext, HelloSiteFeatures.Login | HelloSiteFeatures.ExternalIdentity)
            || siteContext is not null && siteContext.Current?.ExternalSignInEnabled != true)
            return OperationResultFactory.Fail<HelloSignIn<TProfile>>(HelloSiteAccess.Denied());

        var resolved = await externalLogins.ResolveAsync(
            command.Login,
            cancellationToken);
        return resolved.IsSuccess
            ? await CreateSignInAsync(
                resolved.Value,
                command.SessionMetadata,
                cancellationToken)
            : OperationResultFactory.Fail<HelloSignIn<TProfile>>(
                resolved.Errors);
    }

    public async Task<OperationResult<HelloSignIn<TProfile>>> RegisterAsync(
        HelloExternalRegistrationCommand<TProfile> command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);

        if (!options.SelfRegistrationEnabled
            || !HelloSiteAccess.Allows(siteContext, HelloSiteFeatures.Registration | HelloSiteFeatures.ExternalIdentity)
            || siteContext is not null && (siteContext.Current?.SelfRegistrationEnabled != true
                || siteContext.Current.ExternalSignInEnabled != true))
        {
            return OperationResultFactory.Fail<
                HelloSignIn<TProfile>>(
                    HelloRegistrationErrors.Disabled());
        }

        var submittedConsent = command.RegistrationConsent
            ?? HelloRegistrationConsent.None;
        var consentValidation = registrationConsent.Validate(
            submittedConsent);
        if (!consentValidation.IsSuccess)
        {
            return OperationResultFactory.Fail<
                HelloSignIn<TProfile>>(consentValidation.Errors);
        }

        var consent = consentValidation.Value;

        if (registrationAdmission is not null)
        {
            var admitted = await registrationAdmission.CheckAsync(
                HelloRegistrationKind.External,
                cancellationToken);
            if (!admitted.IsSuccess)
            {
                return OperationResultFactory.Fail<
                    HelloSignIn<TProfile>>(admitted.Errors);
            }
        }

        var profile = command.Profile;
        if (registrationConsentProfileEnricher is not null)
        {
            var enriched = registrationConsentProfileEnricher.Enrich(
                profile,
                consent);
            if (!enriched.IsSuccess)
            {
                return OperationResultFactory.Fail<
                    HelloSignIn<TProfile>>(enriched.Errors);
            }

            profile = enriched.Value;
        }

        if (registrationContinuation is not null)
        {
            var prepared = await registrationContinuation.PrepareProfileAsync(profile, HelloRegistrationKind.External, cancellationToken);
            if (!prepared.IsSuccess) return OperationResultFactory.Fail<HelloSignIn<TProfile>>(prepared.Errors);
            profile = prepared.Value;
        }

        var phone = command.Phone;
        if (phone is not null)
        {
            var normalized = phoneInputPolicy.Normalize(phone);
            if (!normalized.IsSuccess)
                return OperationResultFactory.Fail<HelloSignIn<TProfile>>(normalized.Errors);
            phone = normalized.Value;
        }

        var registered = await registration.RegisterExternalAsync(
            new RegisterExternalUserCommand<TProfile>(
                new CreateUserCommand<TProfile>(
                    command.UserName,
                    command.Email,
                    phone,
                    profile)
                {
                    PhoneScope = HelloSiteAccess.PhoneScope(siteContext),
                },
                command.Login),
            cancellationToken);
        return registered.IsSuccess
            ? await CreateSignInAsync(
                registered.Value,
                command.SessionMetadata,
                cancellationToken)
            : OperationResultFactory.Fail<HelloSignIn<TProfile>>(
                registered.Errors);
    }

    public async Task<OperationResult<SignInMethodSnapshot>>
        GetSignInMethodsAsync(
            string accessToken,
            CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(accessToken);

        var validated = await ValidateTokenAsync(
            accessToken,
            cancellationToken);
        if (!validated.IsSuccess)
        {
            return OperationResultFactory.Fail<SignInMethodSnapshot>(
                validated.Errors);
        }

        return await signInMethods.GetAsync(
            validated.Value.Id,
            cancellationToken);
    }

    public Task<OperationResult<HelloStepUpChallenge>> BeginLinkAsync(
        HelloBeginExternalLoginMutationCommand command,
        CancellationToken cancellationToken)
        => BeginMutationAsync(
            command,
            HelloAccountSecurity.ExternalLinkAction,
            cancellationToken);

    public Task<OperationResult<HelloSignIn<TProfile>>> CompleteLinkAsync(
        HelloCompleteExternalLoginMutationCommand command,
        CancellationToken cancellationToken)
        => CompleteMutationAsync(
            command,
            HelloAccountSecurity.ExternalLinkAction,
            link: true,
            cancellationToken);

    public Task<OperationResult<HelloStepUpChallenge>> BeginUnlinkAsync(
        HelloBeginExternalLoginMutationCommand command,
        CancellationToken cancellationToken)
        => BeginMutationAsync(
            command,
            HelloAccountSecurity.ExternalUnlinkAction,
            cancellationToken);

    public Task<OperationResult<HelloSignIn<TProfile>>> CompleteUnlinkAsync(
        HelloCompleteExternalLoginMutationCommand command,
        CancellationToken cancellationToken)
        => CompleteMutationAsync(
            command,
            HelloAccountSecurity.ExternalUnlinkAction,
            link: false,
            cancellationToken);

    private async Task<OperationResult<HelloStepUpChallenge>>
        BeginMutationAsync(
            HelloBeginExternalLoginMutationCommand command,
            string action,
            CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);

        var validated = await ValidateTokenAsync(
            command.AccessToken,
            cancellationToken);
        if (!validated.IsSuccess)
        {
            return OperationResultFactory.Fail<HelloStepUpChallenge>(
                validated.Errors);
        }

        var user = validated.Value;
        var selected = await stepUpMethods.SelectAsync(
            user,
            cancellationToken);
        if (!selected.IsSuccess)
        {
            return OperationResultFactory.Fail<HelloStepUpChallenge>(
                selected.Errors);
        }

        var canSwitch = false;
        if (action == HelloAccountSecurity.ExternalLinkAction
            && selected.Value.Channel == HelloDeliveryChannel.Authenticator
            && await stepUpMethods.AllowsLinkEmailAsync(user.Id, cancellationToken))
        {
            var email = stepUpMethods.Resolve(user, VerificationMethods.OneTimeCode, requireDelivery: true);
            canSwitch = email.IsSuccess;
            if (canSwitch && command.RequestedLinkChannel == HelloDeliveryChannel.Email)
            {
                selected = email;
            }
        }

        if (command.RequestedLinkChannel is { } requested && (!canSwitch || requested != selected.Value.Channel))
        {
            return OperationResultFactory.Fail<HelloStepUpChallenge>(
                new Error(IdentityErrorCodes.VerificationMethodUnavailable,
                    "The verification method is unavailable.", ErrorType.Validation));
        }

        var issued = await stepUp.BeginAsync(
            new BeginStepUpCommand(
                user.Id,
                action,
                HelloAccountSecurity.CreateExternalLoginBinding(
                    command.Login,
                    user.Id,
                    selected.Value),
                selected.Value.Method,
                command.ClientKey),
            cancellationToken);
        if (!issued.IsSuccess)
        {
            return OperationResultFactory.Fail<HelloStepUpChallenge>(
                issued.Errors);
        }

        var delivered = await DeliverStepUpAsync(
            action switch
            {
                HelloAccountSecurity.ExternalLinkAction =>
                    HelloAccountMessageKind.ExternalLoginLinkVerification,
                HelloAccountSecurity.ExternalUnlinkAction =>
                    HelloAccountMessageKind.ExternalLoginUnlinkVerification,
                _ => throw new InvalidOperationException(
                    "The external account operation is unsupported."),
            },
            selected.Value,
            issued.Value,
            cancellationToken);
        return delivered.IsSuccess
            ? OperationResultFactory.Success(
                new HelloStepUpChallenge(
                    issued.Value.ChallengeId,
                    issued.Value.ExpiresAt,
                    selected.Value.Channel)
                {
                    CanSwitchLinkChannel = canSwitch,
                })
            : OperationResultFactory.Fail<HelloStepUpChallenge>(
                delivered.Errors);
    }

    private async Task<OperationResult<HelloSignIn<TProfile>>>
        CompleteMutationAsync(
            HelloCompleteExternalLoginMutationCommand command,
            string action,
            bool link,
            CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);

        var validated = await ValidateTokenAsync(
            command.AccessToken,
            cancellationToken);
        if (!validated.IsSuccess)
        {
            return OperationResultFactory.Fail<HelloSignIn<TProfile>>(
                validated.Errors);
        }

        var user = validated.Value;
        var assurance = IdentitySessionAssurance.None;
        IdentitySessionContext? sourceContext = null;
        if (accessTokenValidators is not null)
        {
            foreach (var validator in accessTokenValidators)
            {
                var source = await validator.ValidateWithAssuranceAsync(command.AccessToken, cancellationToken);
                if (source.IsSuccess && source.Value.User.Id == user.Id
                    && source.Value.User.SecurityStamp == user.SecurityStamp)
                {
                    assurance = source.Value.Assurance;
                    sourceContext = source.Value.Context;
                    break;
                }
            }
        }
        if (user.Version != command.ExpectedVersion)
        {
            return OperationResultFactory.Fail<HelloSignIn<TProfile>>(
                HelloAccountSecurity.ConcurrencyConflict());
        }

        var verified = await verification.VerifyAsync(
            new VerifyVerificationChallengeCommand(
                command.ChallengeId,
                user.Id,
                command.VerificationCode,
                command.ClientKey),
            cancellationToken);
        if (!verified.IsSuccess)
        {
            return HelloAccountSecurity.IsRetryableVerificationResponse(
                verified.Errors)
                ? OperationResultFactory.Fail<HelloSignIn<TProfile>>(
                    verified.Errors)
                : ChallengeRestartRequired<TProfile>(verified.Errors);
        }

        var selected = stepUpMethods.Resolve(
            user,
            verified.Value.Method,
            requireDelivery: false);
        if (!selected.IsSuccess)
        {
            return ChallengeRestartRequired<TProfile>(selected.Errors);
        }

        var authorized = await stepUp.AuthorizeAsync(
            new AuthorizeStepUpCommand(
                user.Id,
                action,
                HelloAccountSecurity.CreateExternalLoginBinding(
                    command.Login,
                    user.Id,
                    selected.Value),
                command.ChallengeId,
                verified.Value.Token),
            cancellationToken);
        if (!authorized.IsSuccess)
        {
            return ChallengeRestartRequired<TProfile>(authorized.Errors);
        }

        var mutated = link
            ? await externalLogins.LinkAsync(
                new LinkExternalLoginCommand(
                    user.Id,
                    command.ExpectedVersion,
                    command.Login),
                cancellationToken)
            : await externalLogins.UnlinkAsync(
                new UnlinkExternalLoginCommand(
                    user.Id,
                    command.ExpectedVersion,
                    command.Login),
                cancellationToken);
        if (!mutated.IsSuccess)
        {
            return RestartRequired<TProfile>(mutated.Errors);
        }

        var revoked = await sessions.RevokeAllAsync(
            new RevokeAllIdentitySessionsCommand(user.Id),
            cancellationToken);
        if (!revoked.IsSuccess)
        {
            return RestartRequired<TProfile>(revoked.Errors);
        }

        var signedIn = await CreateSignInAsync(
            mutated.Value,
            command.SessionMetadata,
            cancellationToken,
            assurance,
            sourceContext);
        return signedIn.IsSuccess
            ? signedIn
            : RestartRequired<TProfile>(signedIn.Errors);
    }

    private async Task<OperationResult<HelloSignIn<TProfile>>>
        CreateSignInAsync(
            IdentityUser<TProfile> user,
            IdentitySessionMetadata metadata,
            CancellationToken cancellationToken,
            IdentitySessionAssurance assurance = IdentitySessionAssurance.None,
            IdentitySessionContext? sourceContext = null)
    {
        var issued = await sessions.CreateAsync(
            new CreateIdentitySessionCommand(
                user.Id,
                user.SecurityStamp,
                metadata)
            { Assurance = assurance, Context = sourceContext ?? HelloSiteAccess.Session(siteContext, HelloAuthenticationMethods.External) },
            cancellationToken);
        return issued.IsSuccess
            ? OperationResultFactory.Success(
                new HelloSignIn<TProfile>(
                    ToAccount(user),
                    ToSession(issued.Value)))
            : OperationResultFactory.Fail<HelloSignIn<TProfile>>(
                issued.Errors);
    }

    private async Task<OperationResult> DeliverStepUpAsync(
        HelloAccountMessageKind kind,
        HelloStepUpMethodSelection selection,
        IssuedVerificationChallenge issued,
        CancellationToken cancellationToken)
    {
        if (string.Equals(
                selection.Method,
                VerificationMethods.TimeBasedOneTimePassword,
                StringComparison.Ordinal))
        {
            return string.IsNullOrWhiteSpace(issued.DeliveryCode)
                ? OperationResultFactory.Success()
                : OperationResultFactory.Fail(
                    new Error(
                        IdentityErrorCodes.VerificationMethodUnavailable,
                        "The authenticator method unexpectedly produced a delivery code.",
                        ErrorType.Failure));
        }

        if (string.IsNullOrWhiteSpace(issued.DeliveryCode)
            || string.IsNullOrWhiteSpace(selection.Destination))
        {
            return OperationResultFactory.Fail(
                new Error(
                    IdentityErrorCodes.VerificationMethodUnavailable,
                    "The verification code could not be delivered.",
                    ErrorType.Failure));
        }

        return await messageSender.SendAsync(
            new HelloAccountMessage(
                Guid.NewGuid(),
                kind,
                selection.Channel,
                selection.Destination,
                null,
                issued.ExpiresAt,
                issued.DeliveryCode),
            cancellationToken);
    }

    private async Task<OperationResult<IdentityUser<TProfile>>>
        ValidateTokenAsync(
            string accessToken,
            CancellationToken cancellationToken)
    {
        OperationResult<IdentityUser<TProfile>>? firstFailure = null;
        if (accessTokenValidators is not null)
        {
            foreach (var validator in accessTokenValidators)
            {
                var result = await validator.ValidateAsync(
                    accessToken,
                    cancellationToken);
                if (result.IsSuccess)
                {
                    return result;
                }

                firstFailure ??= result;
            }
        }

        return firstFailure
            ?? await sessions.ValidateAccessTokenAsync(
                accessToken,
                cancellationToken);
    }

    private static HelloAccount<TProfile> ToAccount(
        IdentityUser<TProfile> user)
        => new(
            user.Id,
            user.Flags,
            user.UserName,
            user.Email,
            user.EmailConfirmed,
            user.Phone,
            user.PhoneConfirmed,
            user.Profile,
            user.Version,
            user.CreatedAt,
            user.ModifiedAt);

    private static HelloSession ToSession(IssuedIdentitySession session)
        => new(
            session.SessionId,
            session.AccessToken,
            session.AccessTokenExpiresAt,
            session.RefreshToken,
            session.RefreshTokenExpiresAt);

    private static OperationResult<HelloSignIn<T>> RestartRequired<T>(
        IReadOnlyCollection<Error> causes)
        => OperationResultFactory.Fail<HelloSignIn<T>>(
            causes.Prepend(
                    new Error(
                        HelloExternalIdentityErrorCodes.RestartRequired,
                        "The account change could not be finalized. Refresh the account and start the operation again.",
                        ErrorType.Conflict))
                .ToArray());

    private static OperationResult<HelloSignIn<T>>
        ChallengeRestartRequired<T>(
            IReadOnlyCollection<Error> causes)
        => OperationResultFactory.Fail<HelloSignIn<T>>(
            causes.Prepend(
                    new Error(
                        HelloExternalIdentityErrorCodes
                            .ChallengeRestartRequired,
                        "The verification challenge can no longer be used. Start the account change again.",
                        ErrorType.Conflict))
                .ToArray());
}
