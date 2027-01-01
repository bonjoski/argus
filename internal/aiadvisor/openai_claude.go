package aiadvisor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bonjoski/kit/redact"
)

type OpenAIProvider struct {
	apiKey     redact.Secret[string]
	model      string
	baseURL    string
	httpClient *http.Client
}

func NewOpenAIProvider(apiKey, model, baseURL string) *OpenAIProvider {
	if model == "" {
		model = "gpt-4o"
	}
	if baseURL == "" {
		baseURL = "https://api.openai.com/v1"
	}
	baseURL = strings.TrimRight(baseURL, "/")
	return &OpenAIProvider{
		apiKey:     redact.NewSecret(apiKey),
		model:      model,
		baseURL:    baseURL,
		httpClient: &http.Client{Timeout: 60 * time.Second},
	}
}

func (o *OpenAIProvider) Name() string { return "openai-compatible" }

type openAIChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIChatRequest struct {
	Model       string              `json:"model"`
	Messages    []openAIChatMessage `json:"messages"`
	Temperature float64             `json:"temperature,omitempty"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error,omitempty"`
}

func (o *OpenAIProvider) Complete(ctx context.Context, req Request) (*Response, error) {
	if len(req.Messages) == 0 {
		return nil, ErrEmptyPrompt
	}
	model := resolveModel(req.Model, o.model)

	messages := make([]openAIChatMessage, 0, len(req.Messages)+1)
	if req.SystemPrompt != "" {
		messages = append(messages, openAIChatMessage{Role: RoleSystem, Content: req.SystemPrompt})
	}
	for _, m := range req.Messages {
		messages = append(messages, openAIChatMessage(m))
	}

	bodyBytes, err := json.Marshal(openAIChatRequest{
		Model:       model,
		Messages:    messages,
		Temperature: req.Temperature,
	})
	if err != nil {
		return nil, fmt.Errorf("openai marshal error: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, o.baseURL+"/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("openai request creation failed: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if !o.apiKey.IsEmpty() {
		httpReq.Header.Set("Authorization", "Bearer "+o.apiKey.Reveal())
	}

	httpResp, err := o.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProviderFailed, err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("openai read response failed: %w", err)
	}

	var oResp openAIChatResponse
	if err := json.Unmarshal(respBytes, &oResp); err != nil {
		if httpResp.StatusCode >= 400 {
			return nil, fmt.Errorf("%w: HTTP %d", ErrProviderFailed, httpResp.StatusCode)
		}
		return nil, fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}

	if oResp.Error != nil {
		return nil, fmt.Errorf("%w: API error: %s", ErrProviderFailed, oResp.Error.Message)
	}
	if httpResp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w: HTTP %d", ErrProviderFailed, httpResp.StatusCode)
	}
	if len(oResp.Choices) == 0 {
		return nil, fmt.Errorf("%w: no choices returned", ErrInvalidResponse)
	}

	return &Response{
		Content:      oResp.Choices[0].Message.Content,
		Model:        model,
		FinishReason: oResp.Choices[0].FinishReason,
		Usage: TokenUsage{
			InputTokens:  oResp.Usage.PromptTokens,
			OutputTokens: oResp.Usage.CompletionTokens,
		},
	}, nil
}

// --- Anthropic Claude Provider ---

type ClaudeProvider struct {
	apiKey     redact.Secret[string]
	model      string
	httpClient *http.Client
	baseURL    string
}

func NewClaudeProvider(apiKey, model string) *ClaudeProvider {
	if model == "" {
		model = "claude-3-5-sonnet-20241022"
	}
	return &ClaudeProvider{
		apiKey:     redact.NewSecret(apiKey),
		model:      model,
		httpClient: &http.Client{Timeout: 60 * time.Second},
		baseURL:    "https://api.anthropic.com/v1",
	}
}

func (c *ClaudeProvider) Name() string { return "anthropic-claude" }

type claudeMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type claudeRequest struct {
	Model       string          `json:"model"`
	MaxTokens   int             `json:"max_tokens"`
	System      string          `json:"system,omitempty"`
	Messages    []claudeMessage `json:"messages"`
	Temperature float64         `json:"temperature,omitempty"`
}

type claudeContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type claudeResponse struct {
	Content    []claudeContentBlock `json:"content"`
	StopReason string               `json:"stop_reason"`
	Usage      struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (c *ClaudeProvider) Complete(ctx context.Context, req Request) (*Response, error) {
	if c.apiKey.IsEmpty() {
		return nil, fmt.Errorf("%w: ANTHROPIC_API_KEY is not configured", ErrProviderFailed)
	}
	if len(req.Messages) == 0 {
		return nil, ErrEmptyPrompt
	}

	model := resolveModel(req.Model, c.model)
	maxTokens := req.MaxTokens
	if maxTokens == 0 {
		maxTokens = 4096
	}

	cReq := claudeRequest{
		Model:       model,
		MaxTokens:   maxTokens,
		System:      req.SystemPrompt,
		Temperature: req.Temperature,
		Messages:    make([]claudeMessage, 0, len(req.Messages)),
	}
	for _, msg := range req.Messages {
		if msg.Role == RoleSystem {
			cReq.System = msg.Content
			continue
		}
		cReq.Messages = append(cReq.Messages, claudeMessage(msg))
	}

	bodyBytes, err := json.Marshal(cReq)
	if err != nil {
		return nil, fmt.Errorf("claude marshal error: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.baseURL, "/")+"/messages", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("claude request creation failed: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", c.apiKey.Reveal())
	httpReq.Header.Set("anthropic-version", "2023-06-01")

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProviderFailed, err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("claude read response failed: %w", err)
	}

	var cResp claudeResponse
	if err := json.Unmarshal(respBytes, &cResp); err != nil {
		if httpResp.StatusCode >= 400 {
			return nil, fmt.Errorf("%w: HTTP %d", ErrProviderFailed, httpResp.StatusCode)
		}
		return nil, fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}

	if cResp.Error != nil {
		return nil, fmt.Errorf("%w: API error (%s): %s", ErrProviderFailed, cResp.Error.Type, cResp.Error.Message)
	}
	if httpResp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w: HTTP %d", ErrProviderFailed, httpResp.StatusCode)
	}

	var texts []string
	for _, block := range cResp.Content {
		if block.Type == "text" {
			texts = append(texts, block.Text)
		}
	}

	return &Response{
		Content:      strings.Join(texts, "\n"),
		Model:        model,
		FinishReason: cResp.StopReason,
		Usage: TokenUsage{
			InputTokens:  cResp.Usage.InputTokens,
			OutputTokens: cResp.Usage.OutputTokens,
		},
	}, nil
}

// --- Google Gemini Provider ---
