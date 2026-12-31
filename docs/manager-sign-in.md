# Use Agent Manager for the Gateway console

This option requires coordinated source builds of this product and Agent Manager. For an unmanaged installation, leave the profile and marker absent and follow the normal sign-in instructions.

## Enable managed sign-in

1. Provision the local identities and roles before switching. Set `GATEWAY_HTTPS_ORIGIN` to the console origin. Omit `GATEWAY_OPERATOR_SSO_CONFIG`. Proxy only the admin listener. Map each subject to an enabled local operator account. Its viewer, operator or owner role controls the available actions. Keep workload authentication on the dedicated agent listener.
2. Follow `docs/managed-products.md` in the Agent Manager source tree. Use a dedicated HTTPS hostname and a private backend. Register the exact callback at `/auth/manager/callback` and grant **Member** on the corresponding application in Manager. Keep each application's browser cookies and client secret separate.
3. Stop the service and put the private `manager-auth.json` profile in the private parent directory of `GATEWAY_OPERATOR_DB`. Set file permissions to 0600 and use the account that runs the service. Set the profile's issuer to the Manager audience and map immutable Manager account IDs to the exact local names. Restart the service.
4. Open `/console` on the product hostname and choose **Sign in with Agent Manager**. Check the destination before approving. Verify both permitted and denied actions. Sign out of Manager and confirm that the next protected request loses access.

## Operate and recover

The product keeps a `manager-auth.required` marker in the same directory. Preserve it when rotating the secret. If the profile is missing or Manager cannot validate a session, restore the profile or connection. A managed outage must not switch the installation back to local login.

To return to unmanaged operation, stop the service, revoke its application grants and remove the registration in Manager. Validate local recovery access and invalidate prior sessions. Remove both private profile and marker under host administration, restore local login settings and verify locally before enabling access.
