# Single sign-on

This page shows how to give users ssh certificates after a single
sign-on login, so that the bouncer can trust the name in them. It
has four parts:

1. A user signs in at the lab's identity provider.
2. An ssh certificate authority gives them a certificate for the day.
3. sshd on the exporter host trusts that authority.
4. The bouncer reads the user name from the certificate, as it does
   for any certificate.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/single-sign-on-dark.svg">
  <img src="images/single-sign-on-light.svg" width="840" alt="alice signs in at the identity provider. The certificate authority gives her laptop an ssh certificate for the day that names alice. She logs in over ssh with it to sshd on the exporter host, which trusts the authority's key. labgrid-bouncer reads the name alice from the certificate and admits her if she holds a place. At login the exporter host talks to neither the provider nor the authority.">
</picture>

The bouncer needs no setting for this. The exporter host needs
neither the provider nor the authority at login: with both stopped, a
valid certificate is still admitted and its session still ends on
release.

Tested with Keycloak 26.8.2 as the provider and step-ca 0.30.2 as the
authority. The commands below are theirs; the idea is the same for
any pair.

## Where the name comes from

The bouncer admits whoever the certificate names. So the authority
should write the name the user signed in with at the provider, and
not a name the user's machine asks for.

Without a template step-ca takes the name from the user's email
address, which is often not the labgrid name. The template below
takes the sign-in name instead.

## Provider and authority

At the provider, create a confidential client, here `step`, with the
standard flow and the redirect URI `http://127.0.0.1:10000/*`.

On the authority's machine, add a provisioner for that client with
the same port:

```
STEPPATH=/etc/step-ca step ca provisioner add keycloak --type OIDC \
    --client-id step --client-secret SECRET \
    --configuration-endpoint https://SSO/realms/REALM/.well-known/openid-configuration \
    --listen-address 127.0.0.1:10000 \
    --ca-config /etc/step-ca/config/ca.json
```

`STEPPATH` is the authority's own step path; without it the command
stops with `requires the '--ca-url' flag`.

Without `--listen-address` the users' `step` picks a random port and
Keycloak refuses the sign-in with `Invalid parameter: redirect_uri`.

## The template

Give every provisioner that signs user certificates this template:

```
{{- if not .Token.preferred_username -}}{{- fail "token has no preferred_username" -}}{{- end -}}
{
	"type": {{ toJson .Type }},
	"keyId": {{ toJson .Token.preferred_username }},
	"principals": {{ toJson (list .Token.preferred_username) }},
	"extensions": {{ toJson .Extensions }},
	"criticalOptions": {{ toJson .CriticalOptions }}
}
```

The certificate's only principal is the name the user signs in with
(`preferred_username`). The key ID is the same name; it is not used
to admit anyone and shows up in logs.

Save it on the authority as `templates/ssh/labgrid.tpl` and name it
in the provisioner's entry in `ca.json`:

```
"options": {
	"ssh": { "templateFile": "templates/ssh/labgrid.tpl" }
}
```

Then restart step-ca.

Two things must be true at the provider:

- Users do not choose their own user name. In Keycloak this is the
  default: "Edit username" is off.
- The sign-in name is the user's labgrid name, the one in the `User`
  column of `labgrid-client who`. A user whose login name on their
  own machine differs sets `LG_USERNAME` to the sign-in name.

Start step-ca after the provider answers. Started before it, step-ca
runs, but after the sign-in every request fails with
`provisioner "keycloak" is disabled due to an initialization error`
until step-ca is restarted.

## The exporter host

Tell sshd to trust the authority's key for user certificates. On
step-ca that key is `certs/ssh_user_ca_key.pub`. Copy it to the host
and name it in a drop-in:

```
TrustedUserCAKeys /etc/ssh/user_ca.pub
```

Then follow [Install](install.md). Nothing there changes.

## What users do

Once per machine, with the address and fingerprint of your authority:

```
step ca bootstrap --ca-url https://CA:9000 --fingerprint FINGERPRINT
```

Once per working day:

```
step ssh login alice@example.org --provisioner PROVISIONER
```

A browser opens for the sign-in. The certificate goes into the user's
ssh agent and is valid for 16 hours; after that the user logs in
again, since a user certificate cannot be renewed. Without a running
ssh agent the command stops before the browser opens. The address is
only a hint: the name comes from the sign-in.

A session that is open when the certificate expires stays open. It
ends when the place is released.

## Check a certificate

After setting up, and after a change to the template, log in as a
test user, here `bob`, write a certificate to a file and list it:

```
step ssh certificate bob@example.org id_test --provisioner PROVISIONER \
    --no-password --insecure
ssh-keygen -L -f id_test-cert.pub
```

The certificate names `bob` and nobody else:

```
        Principals:
                bob
```

`check-setup` does not see the authority's template, so this is the
check for it.

<details>
<summary>Roles in the certificate</summary>

The bouncer can demand a role from every certificate
(`require_principals`) and can always admit a role
(`bypass_principals`, for administrators); see
[Reference](reference.md#configuration). With Keycloak, give the
client its own roles and a client role mapper that adds them to the
ID token. This template appends the roles of the client `step` to the
principals:

```
{{- $roles := list -}}
{{- with .Token.resource_access -}}{{- with index . "step" -}}{{- $roles = .roles -}}{{- end -}}{{- end -}}
{{- if not .Token.preferred_username -}}{{- fail "token has no preferred_username" -}}{{- end -}}
{
	"type": {{ toJson .Type }},
	"keyId": {{ toJson .Token.preferred_username }},
	"principals": {{ toJson (concat (list .Token.preferred_username) $roles) }},
	"extensions": {{ toJson .Extensions }},
	"criticalOptions": {{ toJson .CriticalOptions }}
}
```

No role may have the same name as a labgrid user. The bouncer takes
every principal that is not in `require_principals` for a user name,
so a role named like a user admits everyone who has it to that user's
places.

</details>

<details>
<summary>CI jobs</summary>

A job has no browser. Give each CI identity its own client with a
service account at the provider, and its own provisioner with its own
template at the authority. The job fetches an ID token with the
client's secret and hands it to the authority:

```
step ssh certificate ci id_ci --token "$ID_TOKEN" --no-agent \
    --no-password --insecure
```

Keycloak names the service account of the client `ci-runner`
`service-account-ci-runner`. This template turns that into the
principal `ci-runner`:

```
{{- if not .Token.preferred_username -}}{{- fail "token has no preferred_username" -}}{{- end -}}
{
	"type": {{ toJson .Type }},
	"keyId": {{ toJson .Token.preferred_username }},
	"principals": {{ toJson (list (trimPrefix "service-account-" .Token.preferred_username)) }},
	"extensions": {{ toJson .Extensions }},
	"criticalOptions": {{ toJson .CriticalOptions }}
}
```

The job acquires its place with `LG_USERNAME=ci-runner`. Without a
template such a certificate has no principals and the bouncer refuses
it.

The job's machine needs `step ca bootstrap` once, as a user's does.

If the hosts set `require_principals`, add that role to the
template's principals:
`(list (trimPrefix "service-account-" .Token.preferred_username) "lab-user")`.

Fetch the token right before signing. A token can be used once, and
one issued before step-ca's last start is refused.

</details>

## Limits

- This proves who is behind the ssh login. It does not prove who is
  behind a labgrid name: the coordinator believes the name a client
  states ([Limits](limits.md#what-it-trusts-in-labgrid)).
- The principal is the plain user name, not `HOST/USER`: the
  provider knows the user, not the client host.
- The clocks of the authority and the exporter hosts must agree to
  within a minute. A host whose clock is further behind refuses a
  fresh certificate.
- `step ssh config --host` changes sshd's configuration on the host.
  Run `labgrid-bouncer check-setup` after it.
