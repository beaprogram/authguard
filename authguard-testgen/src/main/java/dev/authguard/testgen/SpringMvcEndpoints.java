package dev.authguard.testgen;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * Reads the endpoints a running Spring MVC application actually routes, from its
 * RequestMappingHandlerMapping. This is the same table the DispatcherServlet uses, so it cannot
 * drift from the code the way a hand-maintained or generated API description can.
 */
public final class SpringMvcEndpoints {

    private SpringMvcEndpoints() {
    }

    public static List<Endpoint> discover(RequestMappingHandlerMapping mapping) {
        List<Endpoint> endpoints = new ArrayList<>();
        for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : mapping.getHandlerMethods().entrySet()) {
            RequestMappingInfo info = entry.getKey();
            HandlerMethod handler = entry.getValue();
            String handlerName = handler.getBeanType().getName() + "#" + handler.getMethod().getName();
            Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
            for (String pattern : info.getPatternValues()) {
                if (methods.isEmpty()) {
                    endpoints.add(new Endpoint("*", pattern, handlerName));
                } else {
                    methods.forEach(m -> endpoints.add(new Endpoint(m.name(), pattern, handlerName)));
                }
            }
        }
        endpoints.sort(Comparator.comparing(Endpoint::path).thenComparing(Endpoint::method));
        return List.copyOf(endpoints);
    }
}
