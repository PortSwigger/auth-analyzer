package com.protect7.authanalyzer.filter;

import java.util.HashMap;
import java.util.Map;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

public class FileTypeFilter extends RequestFilter {

	private static final Map<MimeType, String[]> MIME_TYPE_LABELS = new HashMap<>();
	static {
		MIME_TYPE_LABELS.put(MimeType.SCRIPT, new String[]{"script", "js"});
		MIME_TYPE_LABELS.put(MimeType.CSS, new String[]{"css"});
		MIME_TYPE_LABELS.put(MimeType.IMAGE_JPEG, new String[]{"jpg", "jpeg"});
		MIME_TYPE_LABELS.put(MimeType.IMAGE_PNG, new String[]{"png"});
		MIME_TYPE_LABELS.put(MimeType.IMAGE_GIF, new String[]{"gif"});
		MIME_TYPE_LABELS.put(MimeType.IMAGE_SVG_XML, new String[]{"svg"});
		MIME_TYPE_LABELS.put(MimeType.IMAGE_BMP, new String[]{"bmp"});
		MIME_TYPE_LABELS.put(MimeType.FONT_WOFF, new String[]{"woff"});
		MIME_TYPE_LABELS.put(MimeType.HTML, new String[]{"html", "htm"});
		MIME_TYPE_LABELS.put(MimeType.PLAIN_TEXT, new String[]{"txt"});
		MIME_TYPE_LABELS.put(MimeType.JSON, new String[]{"json"});
		MIME_TYPE_LABELS.put(MimeType.XML, new String[]{"xml"});
	}

	public FileTypeFilter(int filterIndex, String description) {
		super(filterIndex, description);
		setFilterStringLiterals(new String[]{"js", "script", "css", "png", "jpg", "jpeg", "gif", "svg", "bmp", "woff", "ico"});
	}

	@Override
	public boolean filterRequest(ToolType toolType, HttpRequest request, HttpResponse response) {
		if(onOffButton.isSelected()) {
			String url = request.pathWithoutQuery().toLowerCase();
			String[] mimeLabels = null;
			if(response != null) {
				mimeLabels = MIME_TYPE_LABELS.get(response.inferredMimeType());
			}
			for(String fileType : stringLiterals) {
				if(url.endsWith(fileType.toLowerCase()) && !fileType.equals("")) {
					incrementFiltered();
					return true;
				}
				if(mimeLabels != null) {
					for(String mimeLabel : mimeLabels) {
						if(mimeLabel.equals(fileType.toLowerCase())) {
							incrementFiltered();
							return true;
						}
					}
				}
			}
		}
		return false;
	}

	@Override
	public boolean hasStringLiterals() {
		return true;
	}
}
