package com.protect7.authanalyzer.controller;

/**
 * The RequestController processes each HTTP message which is not previously rejected due to filter specification. The RequestController
 * extracts the defined values (CSRF Token and Grep Rules) and modifies the given HTTP Message for each session. Furthermore, the
 * RequestController is responsible for analyzing the response and declare the BYPASS status according to the specified definitions.
 *
 * @author Simon Reinhart
 */

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import com.protect7.authanalyzer.entities.AnalyzerRequestResponse;
import com.protect7.authanalyzer.entities.OriginalRequestResponse;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.entities.Token;
import com.protect7.authanalyzer.entities.TokenPriority;
import com.protect7.authanalyzer.util.BypassConstants;
import com.protect7.authanalyzer.util.CurrentConfig;
import com.protect7.authanalyzer.util.ExtractionHelper;
import com.protect7.authanalyzer.util.GenericHelper;
import com.protect7.authanalyzer.util.RequestModifHelper;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

public class RequestController {

	private static void appendToArray(List<String> lines, String requestLine, HttpRequest request) {
		lines.add(requestLine);
	}

	public static List<String> toHeaderLines(HttpRequest request) {
		List<String> lines = new ArrayList<>();
		lines.add(request.method() + " " + request.path() + " " + request.httpVersion());
		for (burp.api.montoya.http.message.HttpHeader header : request.headers()) {
			lines.add(header.name() + ": " + header.value());
		}
		return lines;
	}

	public void analyze(HttpRequestResponse originalRequestResponse) {

		// Fail-Safe - Check if messageInfo can be processed
		if (originalRequestResponse == null || originalRequestResponse.request() == null) {
			AuthAnalyzerExtension.api.logging().logToError("Cannot analyze request with null values.");
		} else {
			int mapId = CurrentConfig.getCurrentConfig().getNextMapId();
			HttpRequest originalRequest = originalRequestResponse.request();
			HttpResponse originalResponse = originalRequestResponse.response();
			List<String> originalHeaderLines = toHeaderLines(originalRequest);
			for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
				boolean isFiltered = false;
				if(!session.getStatusPanel().isRunning()) {
					AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
							null, BypassConstants.NA, "Filtered due to paused session.", -1, -1);
					session.putRequestResponse(mapId, analyzerRequestResponse);
					session.getStatusPanel().incrementAmountOfFitleredRequests();
					isFiltered = true;
				}
				else if (session.isFilterRequestsWithSameHeader()
						&& isSameHeader(originalHeaderLines, session)) {
					AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
							null, BypassConstants.NA, "Filtered due to same header.", -1, -1);
					session.putRequestResponse(mapId, analyzerRequestResponse);
					session.getStatusPanel().incrementAmountOfFitleredRequests();
					isFiltered = true;
				}
				else if(session.isRestrictToScope() && !scopeMatches(originalRequest, session)) {
					AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
							null, BypassConstants.NA, "Filtered due to scope restriction.", -1, -1);
					session.putRequestResponse(mapId, analyzerRequestResponse);
					session.getStatusPanel().incrementAmountOfFitleredRequests();
					isFiltered = true;
				}
				if(!isFiltered) {

					// Handle Session
					TokenPriority tokenPriority = new TokenPriority();
					HttpRequest modifiedRequest = RequestModifHelper.getModifiedRequest(originalRequest, session, tokenPriority);
					// Analyze modifiedRequest
					List<String> headerLines = toHeaderLines(modifiedRequest);
					List<String> modifiedHeaders = RequestModifHelper.getModifiedHeaders(headerLines, session);
					byte[] body = modifiedRequest.body().getBytes();
					String headerBlock = String.join("\r\n", modifiedHeaders);
					byte[] headerBytes = (headerBlock + "\r\n\r\n").getBytes(StandardCharsets.UTF_8);
					byte[] messageBytes = new byte[headerBytes.length + body.length];
					System.arraycopy(headerBytes, 0, messageBytes, 0, headerBytes.length);
					System.arraycopy(body, 0, messageBytes, headerBytes.length, body.length);
					HttpRequest requestToSend = HttpRequest.httpRequest(originalRequest.httpService(), ByteArray.byteArray(messageBytes));

					// Perform modified request
					HttpRequestResponse sessionRequestResponse = AuthAnalyzerExtension.api.http().sendRequest(requestToSend);

					// Analyze Response of modified Request
					HttpResponse sessionResponse = sessionRequestResponse == null ? null : sessionRequestResponse.response();
					if (sessionRequestResponse != null && sessionRequestResponse.request() != null && sessionResponse != null) {
						// Extract Token Values if applicable
						for (Token token : session.getTokens()) {
							boolean success = false;
							if (token.isAutoExtract()) {
								success = ExtractionHelper.extractCurrentTokenValue(sessionResponse, token);
							}
							if (token.isFromToString()) {
								success = ExtractionHelper.extractTokenWithFromToString(sessionResponse, token);
							}
							if(success) {
								session.getStatusPanel().updateTokenStatus(token);
								// Token value successfully extracted. Set TokenRequestResponse for renew feature.
								if(token.getRequestResponse() == null || token.getPriority() <= tokenPriority.getPriority()) {
									token.setRequestResponse(sessionRequestResponse);
									token.setPriority(tokenPriority.getPriority());
								}
							}
						}
						if(originalResponse != null) {
							BypassConstants bypassConstant = analyzeResponse(originalResponse, sessionResponse);
							AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
									sessionRequestResponse, bypassConstant, null, sessionResponse.statusCode(),
									sessionResponse.body().length());
							session.putRequestResponse(mapId, analyzerRequestResponse);
						}
						else {
							AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
									sessionRequestResponse, BypassConstants.NA, null, sessionResponse.statusCode(),
									sessionResponse.body().length());
							session.putRequestResponse(mapId, analyzerRequestResponse);
						}
					} else {
						AnalyzerRequestResponse analyzerRequestResponse = new AnalyzerRequestResponse(
								null, BypassConstants.NA, "Session Request / Response is null. Probably no response "
									+ "received from server.", -1, -1);
						session.putRequestResponse(mapId, analyzerRequestResponse);
					}
				}
			}
			String url = "";
			String query = originalRequest.query();
			if (query == null || query.isEmpty()) {
				url = originalRequest.pathWithoutQuery();
			}
			else {
				url = originalRequest.pathWithoutQuery() + "?" + query;
			}
			String infoText = null;
			if(originalResponse == null) {
				infoText = "Request Dropped. No Response to show.";
			}
			int originalStatusCode = -1;
			int originalResponseContentLength = -1;
			if(originalResponse != null) {
				originalStatusCode = originalResponse.statusCode();
				originalResponseContentLength = originalResponse.body().length();
			}
			OriginalRequestResponse requestResponse = new OriginalRequestResponse(mapId, originalRequestResponse,
					originalRequest.method(), url, infoText, originalStatusCode, originalResponseContentLength);
			CurrentConfig.getCurrentConfig().getTableModel().addNewRequestResponse(requestResponse);
			GenericHelper.animateBurpExtensionTab();
		}
	}

	private boolean scopeMatches(HttpRequest request, Session session) {
		URL scopeUrl = session.getScopeUrl();
		if(scopeUrl != null) {
			burp.api.montoya.http.HttpService service = request.httpService();
			String protocol = service.secure() ? "https" : "http";
			if(service.host().equals(scopeUrl.getHost()) && protocol.equals(scopeUrl.getProtocol()) &&
					(request.pathWithoutQuery().equals(scopeUrl.getPath()) || scopeUrl.getPath().equals("") || scopeUrl.getPath().equals("/"))) {
				return true;
			}
		}
		return false;
	}

	public boolean isSameHeader(List<String> headers, Session session) {
		String[] headersToReplace = session.getHeadersToReplace().split("\n");
		for (String headerToReplace : headersToReplace) {
			if (!headers.contains(headerToReplace)) {
				return false;
			}
		}
		return true;
	}


	/*
	 * Bypass if: - Both Responses have same Response Body and Status Code
	 *
	 * Potential Bypass if: - Both Responses have same Response Code - Both
	 * Responses have +-5% of response body length
	 *
	 */
	public BypassConstants analyzeResponse(HttpResponse originalResponse, HttpResponse sessionResponse) {
		byte[] originalResponseBody = originalResponse.body().getBytes();
		byte[] sessionResponseBody = sessionResponse.body().getBytes();
		if (Arrays.equals(originalResponseBody, sessionResponseBody)
				&& (originalResponse.statusCode() == sessionResponse.statusCode() || !CurrentConfig.getCurrentConfig().isRespectResponseCodeForSameStatus())) {
			return BypassConstants.SAME;
		}
		if (originalResponse.statusCode() == sessionResponse.statusCode() || !CurrentConfig.getCurrentConfig().isRespectResponseCodeForSimilarStatus()) {
			int range = originalResponseBody.length / (100/CurrentConfig.getCurrentConfig().getDerivationForSimilarStatus());
			int difference = originalResponseBody.length - sessionResponseBody.length;
			// Check if difference is in range
			if (difference <= range && difference >= -range) {
				return BypassConstants.SIMILAR;
			}
		}
		return BypassConstants.DIFFERENT;
	}
}
