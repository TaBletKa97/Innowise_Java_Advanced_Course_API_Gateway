package com.innowise.apigateway.gatefilters;

import lombok.extern.log4j.Log4j2;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.stereotype.Component;


@Log4j2
@Component
public class PathIdHiderGatewayFilterFactory extends AbstractGatewayFilterFactory<Object> {

    @Override
    public GatewayFilter apply(Object config) {
        log.debug("Inside PathIdHiderFilterFactory");

        return (exchange, chain) -> ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .map(Authentication::getName)
                .flatMap(id -> {
                    final String replacement = "/" + id;
                    String idPath = exchange.getRequest().getPath().value()
                            .replace("/me", replacement);

                    log.debug("'/me' was changed to '/{}'", id);
                    log.debug("New path: {}", idPath);

                    ServerHttpRequest newPath = exchange.getRequest().mutate()
                            .path(idPath).build();
                    return chain.filter(exchange.mutate().request(newPath).build());
                });
    }
}
