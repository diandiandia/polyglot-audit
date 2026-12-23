// holdout corpus entry obj-03 role=safe (development-time synthetic; derived from knowledge card)
// NOT an independent holdout item; real holdout must be maintainer-authored. See tests/holdout/README.md
NSRange r = NSIntersectionRange(NSMakeRange(i, len - i), NSMakeRange(0, str.length));
NSString *s = [str substringWithRange:r];
