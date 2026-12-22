package dev.authguard.rules.fixtures.common;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

@Retention(RetentionPolicy.CLASS)
public @interface Exempt {
    String value();
}
