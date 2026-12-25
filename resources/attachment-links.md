# Download links for large attachments

Attachments over 8 MB are taken out of messages that users of this server send.
The recipients get a list with the file names and download links at the start of
the message instead. This does not depend on the protocol: it applies to SMTP
submission, JMAP and Exchange (Outlook, EWS and ActiveSync).

| Variable | Default | |
|---|---|---|
| `STALWART_ATTACHMENT_LINKS_SIZE` | `8MB` | Size of a single attachment above which it becomes a link, such as `500KB` or `20MB`. `off` turns links off. |
| `STALWART_ATTACHMENT_LINKS_RETENTION_MONTHS` | `120` | Months after which the files are deleted, at most `1200`. `0` keeps them. |
| `STALWART_ATTACHMENT_LINKS_TITLE` | by account language | Heading of the list and name of the folder: `Anhänge` for accounts with a German locale, else `Attachments`. |

The links start with the public URL of the server, which has to be reachable for
the recipients over HTTPS.

## Files

The files are stored in a folder of the sender's files, where they are indexed
for full-text search and can be managed over WebDAV or JMAP. They count towards
the sender's quota. The size limit for uploaded files does not apply. A file that
is sent again is stored once and has the same link.

## Retention

Files are deleted 120 months (10 years) after they were last sent. Sending a file
again restarts the time, as the new message has the same link. The links stop
working at that moment; the file is deleted by the next account cleanup, which
runs on the schedule set for expunging in the data retention settings (daily by
default), and its content by the blob cleanup after that. The file is not kept in
the archive of deleted items.

The setting applies to files that are already stored: a shorter time deletes the
older ones with the next cleanup. Nothing is deleted while links are turned off
(`STALWART_ATTACHMENT_LINKS_SIZE=off`), but links still expire.

Only files that the server stored for a link are deleted, wherever they were
moved. Copies, files that were changed, and other files in the folder are kept.
To keep a file for longer, copy it.

## Security

A link holds a random value of 128 bits and a 256-bit keyed hash (BLAKE3), with a
key derived from the OAuth encryption key of the server. It cannot be guessed or
changed to get another file. Whoever has the link can download the file, without
signing in. Changing the OAuth encryption key makes all links invalid.

A link only ever gives the file it was made for. It stops working for good when
the file expires, is deleted or moved to the trash, when its content changes, or
when the account is deleted. The random value belongs to that one file, so a file
stored later never gets the link of a deleted one. Moving or renaming the file
keeps the link; the download has the name that was sent, not the new one.

All these cases get the same answer as a made-up link, so that it does not tell
whether a file ever existed. Made-up links are refused before the server looks up
anything.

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
