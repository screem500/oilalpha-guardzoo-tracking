[العربية](SUBMIT.ar.md)

# Send a sample or a lead

If you received a suspicious Android app or message that uses the name of an aid organisation, a cash-transfer programme, a mapping app or a military unit, it may belong to OilAlpha or GuardZoo. Reports from the field are how these campaigns were found in the first place, so yours matters.

## Do not

- Do not install or open the app, and do not tap the link again.
- Do not post the file or a live link publicly, including in replies to this repository.
- Do not forward the file to friends to ask what it is.

## Send this first, without the file

1. The SHA-256 of the file:
   - Windows: `certutil -hashfile file.apk SHA256`
   - macOS or Linux: `shasum -a 256 file.apk`
   - Android without a computer: send the file name and size instead.
2. The file name and size.
3. The date you received it and the channel: WhatsApp, Telegram, SMS, email or a website.
4. The message text, with your own name, number and other personal details removed.
5. Any link as plain text written safely: `hxxps://example[.]com/app`.

Send it by direct message on X to [@Al7lhh223](https://x.com/Al7lhh223). If the file itself is needed, you will be asked first and told how to send it as a ZIP encrypted with the password `infected`.

## What happens to your report

- Your identity, your number and anything about the person who was targeted are never published.
- Only technical indicators are published, after they are verified: hashes, hostnames, addresses, certificate fingerprints.
- The attacker's numbers and accounts are not published in this repository. With your consent they can be passed privately to the relevant authority, such as the National Cybersecurity Authority in Saudi Arabia, and to the platform's abuse team.
- A sample is shared with antivirus vendors or other researchers only after you agree.
- Live infrastructure is reported to its provider as described in [`takedowns/README.md`](takedowns/README.md), and the result is recorded in the ledger.

## Check your phone yourself

These checks need no tools and take about ten minutes. They look for the OilAlpha builds documented in this repository, including the "Inquiry" app (الاستعلام) that impersonated KSrelief in 2026. Finding nothing does not prove the phone is clean: the next build will use other names. Menu names differ between phone makers.

1. **Apps you did not install.** Settings, Apps, then show all apps, including system apps. Look for MINCOINAC, VNICTR, Google ICON, Google Service, تسهيل2024, or a second app called Settings. These apps hide their icon, so check the list in Settings, not the home screen.
2. **Accessibility.** Settings, Accessibility, then Installed or Downloaded apps. Any service you do not recognise that is switched on is a strong warning sign: spyware uses it to read the screen and press buttons.
3. **Device admin apps.** Settings, Security, then Device admin apps. Switch off anything you do not recognise.
4. **Special access.** Settings, Apps, Special app access: check All files access and Install unknown apps.
5. **Files.** Open the Files app (My Files) and go to Internal storage. Look for:
   - a folder `Config/sys/apps/log` with files named like `log-2025-05-31.txt` (left by any SpyNote spyware, not only OilAlpha);
   - a folder `AppData` with files `meta_data0` to `meta_data7`;
   - a folder `sysdata` with files `sysinfo0` to `sysinfo7`;
   - files whose names start with `AAAxAQBAxAAAAABAYAEA` in a folder `data`, or with `ijXE8U1T32j` in a folder `apps`.
6. **Play Protect.** Play Store, your profile picture, Play Protect, Scan.
7. **For technical users.** With [MVT](https://docs.mvt.re/) on a computer and USB debugging on: `mvt-android check-adb --iocs stix/mvt/oilalpha_guardzoo.stix2`. It compares the installed apps with the package names of the nine known builds ([`iocs/oilalpha/app_ids.txt`](iocs/oilalpha/app_ids.txt)).

If any of these turns up, do not delete the files yet. Follow the steps below, then send what you found as described above.

## If you already installed it

1. Turn on airplane mode.
2. If the report needs evidence, note the app's name and the message before removing anything. If you are in danger, your safety comes first.
3. From another device, change the passwords of WhatsApp, Telegram and your email, and turn on two-step verification.
4. Remove the app from Settings, Apps. If it will not uninstall, first switch it off under Device admin apps and under Accessibility, then uninstall it.
5. If the phone belongs to an organisation, tell its IT or security team at once.

Journalists, aid workers and activists who may be targeted can also contact the Access Now Digital Security Helpline, which works in Arabic: [accessnow.org/help](https://www.accessnow.org/help/).
