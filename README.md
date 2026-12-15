# OJS One · Two-step verification

Two-step verification (TOTP) for Open Journal Systems 3.4, by [OJS One](https://ojsone.com).

> **Free and open source, made by [OJS One](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).** OJS One also provides support, upgrades and security for OJS journals. To talk about your journal, visit [ojsone.com](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).

Users confirm their sign-in with a six-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password, Bitwarden…), or with one of ten single-use backup codes.

## Features

- Required for the roles the site administrator chooses (by default: site administrators, journal managers and section editors); optional for everyone else.
- Setup with a QR code, ten backup codes shown once, and an optional "trust this browser" for up to 90 days.
- Five attempts, then a lock that grows with each new lock (15 min, 30 min, 1 h… up to one day). The user is told by email, through the [email] settings of `config.inc.php`, once per lock.
- Checked on every request: sessions opened before the user set up the verification, or before their role required it, have to pass it too. Setting it up or replacing the app closes the user's other sessions.
- Self-service page: replace the app, regenerate backup codes, revoke trusted browsers, see recent activity.
- Administration page: who still has to set it up, reset a user's verification (site administrators for anyone, journal managers for the users of their journal).
- Secrets encrypted with libsodium; the key is kept outside the database. Backup codes are stored with `password_hash`.
- Interface in English, Spanish and Brazilian Portuguese, with user manuals (PDF) in the three languages.

## Requirements

- OJS 3.4 (3.3 is not supported; 3.5 has not been tested).
- PHP 8 with the sodium extension (included in PHP since 7.2).
- OJS email configured, for the lock notice.

## Installation

Download **`ojsoneTwoFactor-1.1.2.zip`** from the [latest release](https://github.com/ojsone/ojsone-two-factor/releases/latest).

**From OJS (recommended)**

1. Sign in as site administrator and go to *Administration → Site Settings → Plugins*.
2. Click *Upload A New Plugin*, choose the ZIP and save. OJS installs it and creates its tables.
3. Find *OJS One · Two-Step Verification* in the list, enable it and open *Manage* to choose the roles that must use it.

The ZIP is about 3 MB, because it includes the manuals. If OJS rejects it for its size, raise `upload_max_filesize` and `post_max_size` in PHP, or install it from the server.

**From the server**

Unzip the release into `plugins/generic/` of your OJS, so that the files end up in `plugins/generic/ojsoneTwoFactor/`, then enable it as in step 3. The folder must be named exactly `ojsoneTwoFactor`: the *Code → Download ZIP* button of this page gives a folder called `ojsone-two-factor-main`, which OJS does not load until you rename it. With git:

```
git clone https://github.com/ojsone/ojsone-two-factor.git plugins/generic/ojsoneTwoFactor
```

**Updating**: in the plugin list, open the plugin's row, click *Upgrade* and upload the new release ZIP; or replace the folder on the server. Settings and users' setups are kept.

## What it does not cover

- API keys: requests that use an OJS API key are not asked for a code. Delete a user's API key if their account was compromised.
- *Sign in as*: administrators and managers who passed their own verification are not asked for the other user's code.
- Until a user sets it up, whoever knows the password can do it first. Ask users to set it up soon after enabling the plugin; the administration page shows who is pending.

## If someone cannot sign in

- From the website: a site administrator or journal manager resets the user's verification on the administration page. Nobody can reset their own there; the security page does it with a current code.
- From the server, in the OJS folder:

  ```
  php plugins/generic/ojsoneTwoFactor/tools/resetTwoFactor.php <username or email>
  ```

- Emergency switch, which turns the verification off for everyone: add to `config.inc.php`

  ```
  [ojsone2fa]
  disabled = On
  ```

## Uninstalling

OJS does not delete a plugin's tables when the plugin is deleted. Use *Remove all data* on the administration page, or `tools/resetTwoFactor.php --remove-all-data`, before deleting it.

## Data

The plugin does not send data to any external service; the lock notice goes through the email server configured in OJS. Its screens include links to ojsone.com, which only open if the user clicks them.

It stores, in three tables of the OJS database: the encrypted key, the hashes of the backup codes, the trusted browsers (hash of a random token, browser and system name, dates), and an activity log with the date and IP address of each event. The log is kept until the user is deleted or *Remove all data* is used. The encryption key is a file in `files_dir`, which must be included in the backups.

## Third-party code

`classes/Security/QrCode.php` follows the structure of the [QR Code generator library](https://www.nayuki.io/page/qr-code-generator-library) by Project Nayuki (MIT License; full text in `NOTICE`). There are no other bundled libraries.

## Reporting a security problem

Please do not open a public issue. Use *Security → Report a vulnerability* in this repository.

## Tests

The tests are in the repository, not in the release package.

```
php plugins/generic/ojsoneTwoFactor/tests/lockoutCheck.php plugins/generic/ojsoneTwoFactor .
```

Runs against SQLite, without an OJS database: RFC 6238 test vectors, attempt limit, growing locks, one notice per lock and parallel requests.

## Support

The plugin is free. If you need help installing or configuring it, or getting a locked-out user back in, OJS One offers paid support: [ojsone.com/en/contact](https://ojsone.com/en/contact?utm_source=github&utm_medium=readme&utm_content=support).

## License

GNU GPL v3, with the additional terms in `NOTICE`. Copyright (c) 2026 Tricahue Media Software SpA (OJS One).

---

## En español

Verificación en dos pasos para OJS 3.4: códigos de una aplicación autenticadora o códigos de respaldo, obligatoria para los roles que elija el administrador. Tras cinco códigos incorrectos se bloquea por un tiempo que crece con cada bloqueo, y el usuario recibe un aviso por correo (con la configuración de correo de OJS). Manual de usuario en `docs/`.

**Gratis y de código abierto, hecho por [OJS One](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).** OJS One también ofrece soporte, actualizaciones y seguridad para revistas OJS. Para conversar sobre su revista, visite [ojsone.com](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).

**Soporte pagado:** si necesita ayuda para instalarlo o configurarlo, o para recuperar el acceso de un usuario, escriba a [ojsone.com/contacto](https://ojsone.com/es/contacto?utm_source=github&utm_medium=readme&utm_content=support).
