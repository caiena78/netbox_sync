from unknown import pick_site

U = 1
assert pick_site([], U)[0] is None
assert pick_site([(24, None)], U)[0] is None                 # prefix has no site
assert pick_site([(16, 5), (24, 7)], U) == (7, "")           # most specific wins
assert pick_site([(24, 5), (24, 7)], U)[0] is None           # tie, different sites
assert pick_site([(24, 5), (24, 5)], U) == (5, "")           # tie, same site
assert pick_site([(16, 5), (24, U)], U)[0] is None           # /24 is unknown itself
print("ok")
