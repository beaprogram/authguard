package dev.authguard.ledger.security;

import dev.authguard.ledger.domain.Role;
import java.util.List;
import org.springframework.core.MethodParameter;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;

/**
 * Builds {@link AuthenticatedUser} from the already-validated JWT in the security context.
 * Identity and role come only from signed claims; nothing is read from headers or the body.
 */
@Component
public class AuthenticatedUserArgumentResolver implements HandlerMethodArgumentResolver {

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return parameter.getParameterType() == AuthenticatedUser.class;
    }

    @Override
    public AuthenticatedUser resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer,
                                             NativeWebRequest webRequest, WebDataBinderFactory binderFactory) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (!(authentication instanceof JwtAuthenticationToken token)) {
            throw new AuthenticationCredentialsNotFoundException("No bearer token");
        }
        return fromJwt(token.getToken());
    }

    static AuthenticatedUser fromJwt(Jwt jwt) {
        Object uid = jwt.getClaim(JwtConfig.USER_ID_CLAIM);
        if (!(uid instanceof Number number)) {
            throw new AuthenticationCredentialsNotFoundException("Token has no numeric uid claim");
        }
        List<String> roles = jwt.getClaimAsStringList(JwtConfig.ROLES_CLAIM);
        Role role = roles != null && roles.contains(Role.ADMIN.name()) ? Role.ADMIN : Role.USER;
        return new AuthenticatedUser(number.longValue(), jwt.getSubject(), role);
    }
}
