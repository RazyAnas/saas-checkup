# A one-page security self-check

> **Draft.** The questions are ready. The wording still needs to be rewritten by the author.

Six questions for a small software company. There's nothing to install, and you can start with any
one. Only test accounts and systems you own.

## A. Do all admins use two-step login?

- **Check:** Open the admin page of your company email. List everyone with admin rights, and look at
  the two-step login column. Do the same for your cloud account and the place you keep code.
- **First fix:** Turn it on for every admin today. Remove admin rights from anyone who doesn't need
  them. Keep one backup way in, so nobody gets locked out.

## B. Can one customer open another customer's page?

- **Check:** Make two test customers in your own app. Sign in as customer A, open an invoice or a
  file, and copy the link. Sign in as customer B in another browser and open that link. It should be
  refused.
- **First fix:** On the server, compare the owner of the record with the person asking, every time.
  Hiding the button isn't enough.

## C. Are alerts for risky packages turned on?

- **Check:** Open your code repository's security settings. See whether alerts for risky packages are
  on, and whether anyone reads them. On GitHub this is called
  [Dependabot](https://docs.github.com/en/code-security/getting-started/dependabot-quickstart-guide).
- **First fix:** Turn alerts on for your main product. Name one person who looks at them each week,
  starting with the most serious.

## D. Which outside apps can read your data?

- **Check:** In your company email's admin page, find the list of connected apps. For each one, write
  down what it can read and who still uses it.
- **First fix:** Remove the apps nobody uses. Before removing one you aren't sure about, ask the team.

## E. What can your AI bot do without a person agreeing?

- **Check:** List every action it can take: send, delete, refund, change, look up. Mark the ones that
  happen without a person saying yes. No bot? Skip this one.
- **First fix:** Ask for a person's approval before anything that costs money, deletes something or
  goes to a customer. Give the bot access only to the customer it's talking to.

## F. If a login is stolen tonight, who finds out, and how?

- **Check:** Sign in to a test account from a new device. Did anyone get an alert? Who would see it at
  2 a.m.? Do they know how to sign that person out everywhere?
- **First fix:** Send new-device and new-admin alerts to a place someone reads. Write three lines: who
  to call, how to lock the account, and how to sign it out everywhere.

---

**If you only do one thing:** start with A. It's usually the quickest to fix.
