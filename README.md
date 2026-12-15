# OJS One · Two-step verification

Two-step verification (TOTP) for Open Journal Systems 3.4, by [OJS One](https://ojsone.com).

> **Free and open source, made by [OJS One](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).** OJS One also provides hosting, support, upgrades and security for OJS journals. To talk about your journal, visit [ojsone.com](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).

Users confirm their sign-in with a six-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password, Bitwarden…), or with one of ten single-use backup codes.

## Features

- Required for the roles the site administrator chooses (by default: site administrators, journal managers and section editors); optional for everyone else.
- Setup with a QR code, ten backup codes shown once, and an optional "trust this browser" for up to 90 days.
- Five attempts, then a lock that grows with each new lock (15 min, 30 min, 1 h… up to one day). The user is told by email, through the [email] settings of `config.inc.php`, once per lock.
- Self-service page: replace the app, regenerate backup codes, revoke trusted browsers, see recent activity.
- Administration page: who still has to set it up, reset a user's verification (site administrators for anyone, journal managers for the users of their journal).
- Secrets encrypted with libsodium; the key is kept outside the database. Backup codes are stored with `password_hash`.
- Interface in English, Spanish and Brazilian Portuguese, with user manuals (PDF) in the three languages.

## Requirements

- OJS 3.4 (3.3 is not supported; 3.5 has not been tested).
- PHP 8 with the sodium extension (included in PHP since 7.2).
- OJS email configured, for the lock notice.

## Installation

1. Copy the `ojsoneTwoFactor` folder to `plugins/generic/`, or install it from the plugin gallery.
2. As site administrator, enable it in *Administration → Site Settings → Plugins* and open *Manage* to choose the roles that must use it.

## If someone cannot sign in

- From the website: a site administrator or journal manager resets the user's verification on the administration page.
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

## Tests

```
php plugins/generic/ojsoneTwoFactor/tests/lockoutCheck.php plugins/generic/ojsoneTwoFactor .
```

Runs against SQLite, without an OJS database: RFC 6238 test vectors, attempt limit, growing locks, one notice per lock and parallel requests.

## License

GNU GPL v3, with the additional terms in `NOTICE`. Copyright (c) 2026 Tricahue Media Software SpA (OJS One).

---

## En español

Verificación en dos pasos para OJS 3.4: códigos de una aplicación autenticadora o códigos de respaldo, obligatoria para los roles que elija el administrador. Tras cinco códigos incorrectos se bloquea por un tiempo que crece con cada bloqueo, y el usuario recibe un aviso por correo (con la configuración de correo de OJS). Manual de usuario en `docs/`.

**Gratis y de código abierto, hecho por [OJS One](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).** OJS One también ofrece hosting, soporte, actualizaciones y seguridad para revistas OJS. Para conversar sobre su revista, visite [ojsone.com](https://ojsone.com/?utm_source=github&utm_medium=readme&utm_content=plugin-2fa).
