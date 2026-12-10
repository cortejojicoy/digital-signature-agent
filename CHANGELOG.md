# Changelog

Short and plain: what changed for people using the agent. The release
workflow copies a version's bullets into its GitHub release.

When tagging a release, rename `Unreleased` to the version, e.g.
`## 0.3.0 (2026-10-05)`.

## Unreleased

- **Sign-in prompt**: after you click **Send for Signature** in an app, UPLB Signature asks right away to sign in the browser tab that went to the hub. It shows the document and the same code as the page; approve with Touch ID, Windows Hello or your certificate password, and the tab signs in where it is
- **Open** moves the UPLB Signature tab you already have to the document, with no new tab and no Touch ID (signing still asks). It opens a new tab only when there's no hub tab, and says **Opened in your UPLB Signature tab.** when it reused one
- **Verify**: when a signed PDF lands in Downloads, one notification offers to check it (**IPCR Q3 2026.pdf is signed. Verify it?**). Verify a PDF lists the last ones, and a switch there turns this off
- Right-click a PDF and choose **Verify with UPLB Signature**: in Explorer after installing, and in Finder after **Add to Finder** on the Verify screen
- Verify reads the Verify button UPLB Signature prints on signed PDFs, and warns when it points to a site this computer isn't paired with, or names a document the file isn't a copy of
- **Check it in the app** on a UPLB Signature Verify page opens Verify a PDF

- **To sign**: a new tile, first in the tools row, shows how many documents wait on your signature at UPLB Signature. Its screen lists them by app, and **Open** signs you in with Touch ID or Windows Hello and lands on the document
- A notification says when a document needs your signature (**IPCR Q3 2026 needs your signature**, or **3 documents need your signature**), and reminds you once a day while one still waits. The tray menu shows **3 to sign**
- When an app moves to signing through UPLB Signature, its old pairing on this computer is removed by itself, once: **Performance now signs through UPLB Signature.**

- **Open** next to a paired UPLB Signature hub signs you in there in your browser, after Touch ID or Windows Hello. No code to type, and the link works once, for a minute
- The browsers this computer signed in to are listed under the app (**Signed in on 2 browsers**), and can be signed out one at a time or with **Sign out everywhere**. The list updates live where the hub supports it
- Unpairing a hub also signs out the browsers this computer signed in to there, and **Unpair** says so first

- The window no longer scrolls: everything fits, and only the list of paired apps scrolls when it's long
- **Verify a PDF** and **Card reader** sit side by side at the bottom of the window. Card reader opens its own screen to set up readers
- **Developer mode** moved to the About dialog (click the version number)
- **Unpair** asks first and says what happens: the app stops accepting signatures from this computer, and requests waiting for it are cancelled
- Smart-card (PC/SC) readers need no set-up. Readers that type the card number like a keyboard are set up under **Card reader**
- Keyboard-type card readers such as the common "IC Reader" work as soon as they're plugged in, with no set-up. **Card reader** lists them as found automatically
- On a Mac, the agent asks for the Input Monitoring permission these readers need when you first use one: allow it in the macOS prompt, or with **Open Settings** in the card prompt, and the wait for your card carries on by itself
- A reader plugged in while the agent waits for your card is used at once, without approving again
- Fixed: on a Mac, Input Monitoring could stay off for the agent after an update even with its switch on in System Settings (the switch belonged to the previous copy). **Allow** now clears that and asks again for this copy, and **Restart agent** applies the switch

- ID cards: an app can bind your signature to your ID card, such as your UPLB ID. After you approve, tap the card on a USB card reader, then approve with Touch ID or Windows Hello
- The card's number stays on this computer. Apps receive only a code derived from it, signed together with the document
- A card left on the reader doesn't count: the agent waits for a new tap. Tapping the wrong card says so, and you can tap again

- Verify a PDF: open a signed PDF with Kukux Sign Agent (Open With), drop it on the window, or choose it. The agent checks the file's signature on this computer and asks your paired apps whether it's a copy they issued, and shows who has signed
- Only the file's fingerprint goes to your paired apps; the file itself stays on this computer
- With a software certificate, **Open in Kukux Sign Agent** pairs without an address or code: check the app and enter your certificate's password
- Your certificate's password approves pairing and every signing, in place of Touch ID / Windows Hello. After 5 wrong passwords the agent waits before the next try
- Switching key storage unpairs the apps that used the other storage and deletes their keys, after asking. The imported certificate stays unless you remove it too
- Certificates imported by earlier test builds need to be imported again
- Choose where your signing key lives: this computer's security chip (Secure Enclave / TPM), or a software certificate
- Import a .p12 or .pfx certificate, such as your PNPKI certificate: see its name, issuer and expiry before importing. Its key is locked to this computer and can't be exported (macOS 15 or later, Windows)
- Pair apps with your certificate: the app checks its issuer and that it hasn't been revoked
- The status window lists the apps paired with the key storage you chose
- Sign in to the UPLB Signature Hub from this computer: check the code your browser shows, then approve with Touch ID or Windows Hello
- The confirm window says which app asked, e.g. "performance asks: IPCR Q3"
- Approve moving your signature to a new computer
- Your name appears in the agent once you tell the hub who you are
- Pairing now points to **Pair this computer** on the website
- Answers an app's "is this your paired computer?" check silently, so apps that require it can let you sign from this computer
- Pair one computer with several apps, one signature per app
- Re-pairing the same account now updates your device instead of adding a new one
- See your other paired devices for each app
- Knows what your computer is, from MacBook Air to all-in-one PC
- Virtual machines can't pair by default
- Unpairing offline now finishes once you're back online
- One computer per account for each app: pairing a second computer tells you which one to remove first
- Re-pairing works on computers without a hardware id, and after a logic-board swap
- PCs that share a placeholder firmware id are no longer mistaken for one computer
- Unpairing while the app can't be reached now asks before removing your signature
- The status window lists unpairs the app hasn't heard about yet, with Retry now
- Windows fit their content instead of a fixed size
- Click the version to see what the agent does and update it
- Free Mac builds now update themselves instead of opening the download page
- The installer shows each step: what it downloads, checks and installs

## 0.2.2 (2026-10-01)

- Release builds now get their version from the tag

## 0.2.1 (2026-10-01)

- Smaller update button next to the version number

## 0.2.0 (2026-10-01)

- Check for updates and see what's new before installing
- Developer mode: pair with test apps on your network over HTTP
- Icon buttons with labels on hover

## 0.1.0 (2026-09-30)

- First release: pair with an app and approve signings with Touch ID or Windows Hello
- Your signing key stays in the Secure Enclave or TPM
