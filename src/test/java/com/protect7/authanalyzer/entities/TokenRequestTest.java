package com.protect7.authanalyzer.entities;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import org.junit.Test;

import burp.api.montoya.http.HttpService;

import com.protect7.authanalyzer.support.AbstractTest;

public class TokenRequestTest extends AbstractTest {

	@Test
	public void constructorStoresAllAttributes() {
		HttpService service = HttpService.httpService("example.com", 8080, true);
		byte[] request = "GET / HTTP/1.1\r\n\r\n".getBytes();

		TokenRequest tokenRequest = new TokenRequest(42, request, service, 7);

		assertEquals(42, tokenRequest.getId());
		assertArrayEquals(request, tokenRequest.getRequest());
		assertEquals(service, tokenRequest.getHttpService());
		assertEquals(7, tokenRequest.getPriority());
	}

	@Test
	public void handlesNullRequestAndService() {
		TokenRequest tokenRequest = new TokenRequest(1, null, null, 0);

		assertEquals(1, tokenRequest.getId());
		assertEquals(null, tokenRequest.getRequest());
		assertEquals(null, tokenRequest.getHttpService());
		assertEquals(0, tokenRequest.getPriority());
	}
}
