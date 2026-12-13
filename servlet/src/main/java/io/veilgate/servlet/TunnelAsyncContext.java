package io.veilgate.servlet;

import java.io.IOException;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;

/** The container's AsyncContext, except that {@link #complete()} first seals what the handler wrote. */
final class TunnelAsyncContext implements AsyncContext {

    private final AsyncContext delegate;
    private final SealingResponse sealing;

    TunnelAsyncContext(AsyncContext delegate, SealingResponse sealing) {
        this.delegate = delegate;
        this.sealing = sealing;
    }

    @Override
    public void complete() {
        try {
            sealing.seal();
        } catch (IOException e) {
            // the client went away; still let the container finish the request
        } finally {
            delegate.complete();
        }
    }

    @Override
    public ServletRequest getRequest() { return delegate.getRequest(); }

    @Override
    public ServletResponse getResponse() { return delegate.getResponse(); }

    @Override
    public boolean hasOriginalRequestAndResponse() { return delegate.hasOriginalRequestAndResponse(); }

    @Override
    public void dispatch() { delegate.dispatch(); }

    @Override
    public void dispatch(String path) { delegate.dispatch(path); }

    @Override
    public void dispatch(ServletContext context, String path) { delegate.dispatch(context, path); }

    @Override
    public void start(Runnable run) { delegate.start(run); }

    @Override
    public void addListener(AsyncListener listener) { delegate.addListener(listener); }

    @Override
    public void addListener(AsyncListener listener, ServletRequest servletRequest, ServletResponse servletResponse) {
        delegate.addListener(listener, servletRequest, servletResponse);
    }

    @Override
    public <T extends AsyncListener> T createListener(Class<T> clazz) throws ServletException {
        return delegate.createListener(clazz);
    }

    @Override
    public void setTimeout(long timeout) { delegate.setTimeout(timeout); }

    @Override
    public long getTimeout() { return delegate.getTimeout(); }
}
