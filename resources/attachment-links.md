# Download links for large attachments

Attachments over 8 MB are taken out of messages that users of this server send.
The recipients get a list with the file names and download links at the start of
the message instead. This does not depend on the protocol: it applies to SMTP
submission, JMAP and Exchange (Outlook, EWS and ActiveSync).

| Variable | Default | |
|---|---|---|
| `STALWART_ATTACHMENT_LINKS_SIZE` | `8MB` | Size of a single attachment above which it becomes a link, such as `500KB` or `20MB`. `off` turns links off. |
| `STALWART_ATTACHMENT_LINKS_TITLE` | by account language | Heading of the list and name of the folder: `Anhänge` for accounts with a German locale, else `Attachments`. |

The links start with the public URL of the server, which has to be reachable for
the recipients over HTTPS.

## Files

The files are stored in a folder of the sender's files, where they are indexed
for full-text search and can be managed over WebDAV or JMAP. They count towards
the sender's quota. The size limit for uploaded files does not apply. A file that
is sent again is stored once and has the same link.

Links do not expire. Deleting or changing the file makes its links invalid,
moving or renaming it does not.

## Security

A link holds a 256-bit keyed hash (BLAKE3) over the account, the file and its
content, with a key derived from the OAuth encryption key of the server. It
cannot be guessed or changed to get another file. Whoever has the link can
download the file, without signing in. Changing the OAuth encryption key makes
all links invalid.

Files are always sent as a download, never displayed by the browser.

## Sent copies

The copy in the Sent folder has the same list and links as the message that the
recipients got, and in addition the Bcc field, if there was one.

- JMAP: when the client moves the message with `onSuccessUpdateEmail`, a new
  message takes the place of the draft. Clients that move the message with a
  separate request keep the original.
- IMAP: clients upload the copy themselves. It is changed when it arrives in the
  Sent folder after the message was sent, and within a day.

## Not changed

- Signed and encrypted messages (S/MIME, PGP), as this would break them.
- Images shown in the text, calendar invitations and `winmail.dat`.
- Resent (redirected) messages, and messages with a damaged structure.
- Any message whose attachments cannot be stored, for example because the quota
  is exceeded. It is sent with its attachments.
