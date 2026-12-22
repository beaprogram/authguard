package dev.authguard.rules.fixtures.bad;

import com.nimbusds.jwt.JWTParser;
import java.text.ParseException;

/** Parses tokens outside the JWT configuration class, without verifying them. */
public class RogueTokenReader {

    public String subject(String token) throws ParseException {
        return JWTParser.parse(token).getJWTClaimsSet().getSubject();
    }
}
