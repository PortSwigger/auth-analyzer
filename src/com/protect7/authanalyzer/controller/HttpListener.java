package com.protect7.authanalyzer.controller;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import com.protect7.authanalyzer.filter.RequestFilter;
import com.protect7.authanalyzer.util.CurrentConfig;

public class HttpListener implements HttpHandler, ProxyRequestHandler {

	private final CurrentConfig config = CurrentConfig.getCurrentConfig();

	@Override
	public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
		return RequestToBeSentAction.continueWith(request);
	}

	@Override
	public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
		if (config.isRunning()) {
			ToolType toolType = response.toolSource().toolType();
			HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(response.initiatingRequest(), response);
			if (!isFiltered(toolType, message)) {
				config.performAuthAnalyzerRequest(message);
			}
		}
		return ResponseReceivedAction.continueWith(response);
	}

	@Override
	public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest request) {
		return ProxyRequestReceivedAction.continueWith(request);
	}

	@Override
	public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest request) {
		if (config.isRunning() && config.isDropOriginal()) {
			HttpRequestResponse message = HttpRequestResponse.httpRequestResponse(request, null);
			if (!isFiltered(ToolType.PROXY, message)) {
				config.performAuthAnalyzerRequest(message);
				return ProxyRequestToBeSentAction.drop();
			}
		}
		return ProxyRequestToBeSentAction.continueWith(request);
	}

	private boolean isFiltered(ToolType toolType, HttpRequestResponse message) {
		HttpRequest request = message.request();
		HttpResponse response = message.response();
		for (int i = 0; i < config.getRequestFilterList().size(); i++) {
			RequestFilter filter = config.getRequestFilterAt(i);
			if (filter.filterRequest(toolType, request, response)) {
				return true;
			}
		}
		return false;
	}
}
