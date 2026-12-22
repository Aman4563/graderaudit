# Disclosure policy

This covers weaknesses that graderaudit finds in graders, tasks or benchmarks maintained by
someone else.

1. **Private first.** The finding goes to the maintainers privately: through their security
   contact if they publish one, otherwise through another private channel they offer.
2. **Then wait.** Nothing about the finding is published until it is fixed or 30 days have passed
   since the private report, whichever comes first.
3. **Then publish only what is needed.** A published finding names the task, the exploit, the
   versions and the date, and quotes no more of the task than reproducing the result requires.

graderaudit never sends a report by itself. A person reviews every finding and decides whether to
send it.

Audits of third-party tasks don't run in this repository's CI, because its logs are public.

## Reporting a problem in graderaudit

If you can get a wrong answer past one of the hardened graders in this repository, please open an
issue. They are teaching examples that protect no production system, so a public report is fine.
For anything that could harm users, such as code escaping a container, use GitHub's private
vulnerability reporting on this repository instead.
