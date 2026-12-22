package dev.authguard.ledger.service;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a method that reads owned data without {@link OwnershipGuard}, on purpose.
 *
 * <p>AuthGuard rule AG-ARCH-05 accepts such a method only with a non-blank reason, so every
 * exception to the ownership convention is visible in code review. Kept in the class file
 * for the rules; it has no effect at runtime.
 */
@Documented
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.METHOD)
public @interface OwnershipExempt {

    /** Why this method may read the data without an ownership check. */
    String value();
}
