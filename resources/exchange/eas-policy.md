# ActiveSync mobile device policies

Set `STALWART_EAS_POLICY_FILE` to the path of a JSON file to enforce mobile
device policies. Without the variable, devices get the built-in policy that
allows everything and nothing is enforced.

Start from [eas-policy.example.json](eas-policy.example.json). The settings have
the names, values and defaults of Exchange's `New-MobileDeviceMailboxPolicy`;
settings that are left out keep the Exchange default.

- `Policies`: the policies. With more than one, exactly one needs
  `"IsDefault": true`.
- `Assignments`: email address of a user or group, and the name of its policy.
  An address of the user wins over one of a group. Do not assign different
  policies to two groups that share members.

With Docker, mount the directory of the file rather than the file itself, or
edits made by replacing the file are not seen.

## Changes

The file is checked every 15 seconds, no restart is needed. A changed policy is
sent to its devices on their next request other than `Ping`.

If an edit makes the file invalid, the previous policies stay in force. If it is
invalid or missing at startup, ActiveSync answers 503 until it is fixed. Both are
logged. Unknown settings make a file invalid, so that typos are not overlooked.

## What is enforced where

By the server:

- Devices get no data before they confirmed the current policy. With
  `AllowNonProvisionableDevices` (default `true`), devices that cannot apply it,
  or do not support policies at all, are let in anyway. Set it to `false` for
  strict enforcement.
- `AllowExternalDeviceManagement`, `DevicePolicyRefreshInterval`.
- `AttachmentsEnabled`, `MaxAttachmentSize` for attachment downloads. Attachments
  contained in a message that is downloaded as a whole (MIME) are not affected.
- `MaxEmailAgeFilter`, `MaxCalendarAgeFilter`.

By the device: everything else, such as passwords, encryption and camera. The
server has to rely on the confirmation of the device, as Exchange does, and many
devices support only some of the settings.

## Differences from Exchange

- Time spans are written `[days.]hh:mm:ss`, sizes as bytes or with `KB`, `MB` or
  `GB`, both also as `"Unlimited"`.
- `DevicePolicyRefreshInterval` is at least one hour and starts at the same time
  for all devices, not with the last provisioning of each device.
- `DeviceEncryptionEnabled` has the effect of `RequireDeviceEncryption`.
- Accepted, but without effect: `AllowApplePushNotifications`,
  `AllowGooglePushNotifications`, `AllowMicrosoftPushNotifications`,
  `AllowMobileOTAUpdate`, `MobileOTAUpdateMode`, `IrmEnabled`,
  `UNCAccessEnabled`, `WSSAccessEnabled`.
