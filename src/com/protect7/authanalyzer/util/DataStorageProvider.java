package com.protect7.authanalyzer.util;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.protect7.authanalyzer.entities.Session;
import com.protect7.authanalyzer.filter.RequestFilter;
import burp.AuthAnalyzerExtension;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

public class DataStorageProvider {

	private static final String SITEMAP_HOST = "authanalyzer.storage.local";
	private static final String SETTINGS_PATH = "/settings";
	private static final HttpService HTTPSERVICE = HttpService.httpService(SITEMAP_HOST, 443, true);
	private static final String SETTINGS_URL = "https://" + SITEMAP_HOST + SETTINGS_PATH;
	private static final String PREFIX = SETTINGS_URL;

	public static String getSetupAsJsonString() {
		JsonArray sessionArray = new JsonArray();
		for (Session session : CurrentConfig.getCurrentConfig().getSessions()) {
			Gson gson = new GsonBuilder().setExclusionStrategies(session.getExclusionStrategy()).create();
			String sessionJsonAsString = gson.toJson(session);
			JsonObject sessionElement = new JsonParser().parse(sessionJsonAsString).getAsJsonObject();
			sessionElement.addProperty("name", session.getName());
			sessionArray.add(sessionElement);
		}

		JsonObject sessionsObject = new JsonObject();
		sessionsObject.add("sessions", sessionArray);

		JsonArray filterArray = new JsonArray();
		for (RequestFilter filter : CurrentConfig.getCurrentConfig().getRequestFilterList()) {
			JsonObject filterElement = new JsonParser().parse(filter.toJson()).getAsJsonObject();
			filterArray.add(filterElement);
		}
		sessionsObject.add("filters", filterArray);
		return sessionsObject.toString();
	}

	public static void saveSetup() {
		HttpRequestResponse message = getSettingsMessage();
		if (message != null) {
			AuthAnalyzerExtension.api.siteMap().add(message);
		}
	}

	public static String loadSetup() {
		String prefix = PREFIX;
		for (HttpRequestResponse message : AuthAnalyzerExtension.api.siteMap().requestResponses()) {
			if (message.request().url().startsWith(prefix)) {
				try {
					return new String(message.response().body().getBytes());
				}
				catch (Exception e) {
					return null;
				}
			}
		}
		return null;
	}

	public static void saveMessage(int id, String session, HttpRequestResponse message) {

	}

	public HttpRequestResponse loadMessage(int id, String session) {
		return null;
	}

	private static HttpRequestResponse getSettingsMessage() {
		try {
			HttpRequest request = HttpRequest.httpRequestFromUrl(SETTINGS_URL);
			String responseJson = getSetupAsJsonString();
			String rawResponse = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + responseJson;
			HttpResponse response = HttpResponse.httpResponse(rawResponse);
			return HttpRequestResponse.httpRequestResponse(request, response);
		} catch (Exception e) {
			return null;
		}
	}
}
