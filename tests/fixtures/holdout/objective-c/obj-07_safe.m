// holdout corpus entry obj-07 role=safe (development-time synthetic; derived from knowledge card)
// NOT an independent holdout item; real holdout must be maintainer-authored. See tests/holdout/README.md
SEL action = [self.allowedActions objectForKey:selName];
if (!action) return;
[self performSelector:action withObject:payload];
