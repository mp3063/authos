<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Api\Traits\ApiControllerHelpers;
use App\Http\Controllers\Api\Traits\FindsOrgScopedWebhooks;
use App\Http\Requests\Webhook\StoreWebhookRequest;
use App\Http\Requests\Webhook\UpdateWebhookRequest;
use App\Http\Resources\WebhookResource;
use App\Models\Webhook;
use App\Services\WebhookService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpFoundation\Response;

class WebhookController extends BaseController
{
    use ApiControllerHelpers;
    use FindsOrgScopedWebhooks;

    public function __construct(
        protected WebhookService $webhookService
    ) {
        $this->middleware('auth:api');
    }

    /**
     * Display a paginated listing of webhooks
     *
     * @group Webhook Management
     */
    public function index(Request $request): JsonResponse
    {
        $this->authorize('viewAny', Webhook::class);

        $request->validate([
            'page' => 'sometimes|integer|min:1',
            'per_page' => 'sometimes|integer|min:1|max:100',
            'search' => 'sometimes|string|max:255',
            'sort' => 'sometimes|string|in:name,url,created_at,updated_at,last_delivered_at',
            'order' => 'sometimes|string|in:asc,desc',
            'is_active' => 'sometimes|boolean',
            'event' => 'sometimes|string',
        ]);

        $query = Webhook::query()->with(['organization']);

        // Enforce organization-based data isolation for non-super-admin users
        if (! $this->isSuperAdmin()) {
            $query->where('organization_id', $this->getAuthenticatedUser()->organization_id);
        }

        // Apply filters
        if ($request->has('search')) {
            $search = $request->search;
            $query->where(function ($searchQuery) use ($search) {
                $searchQuery->whereLike('name', "%$search%")
                    ->orWhereLike('url', "%$search%")
                    ->orWhereLike('description', "%$search%");
            });
        }

        if ($request->has('is_active')) {
            $query->where('is_active', $request->boolean('is_active'));
        }

        // Support filter[is_active] parameter
        if ($request->has('filter.is_active')) {
            $query->where('is_active', $request->boolean('filter.is_active'));
        }

        if ($request->has('event')) {
            $query->whereJsonContains('events', $request->event);
        }

        // Apply sorting
        $sort = $request->input('sort', 'created_at');
        $order = $request->input('order', 'desc');
        $query->orderBy($sort, $order)->orderBy('id', $order);

        // Paginate
        $perPage = $request->input('per_page', 15);
        $webhooks = $query->paginate($perPage);

        return $this->paginatedResponse(
            $webhooks,
            null,
            WebhookResource::class
        );
    }

    /**
     * Store a newly created webhook
     *
     * @group Webhook Management
     */
    public function store(StoreWebhookRequest $request): JsonResponse
    {
        $this->authorize('create', Webhook::class);

        try {
            $organization = $this->getCurrentOrganization();

            if (! $organization) {
                return $this->errorResponse(
                    'Organization not found',
                    Response::HTTP_BAD_REQUEST
                );
            }

            $webhook = $this->webhookService->createWebhook(
                $organization,
                $request->validated()
            );

            return $this->createdResourceResponse(
                $webhook,
                WebhookResource::class,
                'Webhook created successfully'
            );
        } catch (ValidationException $e) {
            return $this->validationErrorResponse($e->errors(), $e->getMessage());
        } catch (\Exception $e) {
            report($e);

            return $this->errorResponse(
                'Failed to create webhook',
                Response::HTTP_INTERNAL_SERVER_ERROR
            );
        }
    }

    /**
     * Display the specified webhook
     *
     * @group Webhook Management
     */
    public function show(string $id): JsonResponse
    {
        $webhook = $this->findWebhookWithOrgScope($id, 'view', [
            'organization',
            'deliveries' => fn ($query) => $query->latest()->limit(10),
        ]);

        if (! $webhook) {
            return $this->notFoundResponse('Webhook not found');
        }

        return $this->resourceResponse(
            $webhook,
            WebhookResource::class
        );
    }

    /**
     * Update the specified webhook
     *
     * @group Webhook Management
     */
    public function update(UpdateWebhookRequest $request, string $id): JsonResponse
    {
        $webhook = $this->findWebhookWithOrgScope($id, 'update');

        if (! $webhook) {
            return $this->notFoundResponse('Webhook not found');
        }

        try {
            $updatedWebhook = $this->webhookService->updateWebhook(
                $webhook,
                $request->validated()
            );

            return $this->updatedResourceResponse(
                $updatedWebhook,
                WebhookResource::class,
                'Webhook updated successfully'
            );
        } catch (ValidationException $e) {
            return $this->validationErrorResponse($e->errors(), $e->getMessage());
        } catch (\Exception $e) {
            report($e);

            return $this->errorResponse(
                'Failed to update webhook',
                Response::HTTP_INTERNAL_SERVER_ERROR
            );
        }
    }

    /**
     * Remove the specified webhook
     *
     * @group Webhook Management
     */
    public function destroy(string $id): JsonResponse
    {
        $webhook = $this->findWebhookWithOrgScope($id, 'delete');

        if (! $webhook) {
            return $this->notFoundResponse('Webhook not found');
        }

        try {
            $this->webhookService->deleteWebhook($webhook);

            return $this->noContentResponse();
        } catch (\Exception $e) {
            report($e);

            return $this->errorResponse(
                'Failed to delete webhook',
                Response::HTTP_INTERNAL_SERVER_ERROR
            );
        }
    }

    /**
     * Send a test webhook delivery
     *
     * @group Webhook Actions
     */
    public function test(string $id): JsonResponse
    {
        $webhook = $this->findWebhookWithOrgScope($id, 'update');

        if (! $webhook) {
            return $this->notFoundResponse('Webhook not found');
        }

        try {
            $delivery = $this->webhookService->testWebhook($webhook);

            return $this->successResponse(
                [
                    'message' => 'Test webhook sent successfully',
                    'delivery_id' => $delivery->id,
                    'status' => $delivery->status?->value ?? $delivery->status,
                    'status_code' => $delivery->http_status_code,
                    'response_time_ms' => $delivery->request_duration_ms,
                    'sent_at' => $delivery->sent_at?->toISOString(),
                ],
                'Test webhook sent successfully'
            );
        } catch (\Exception $e) {
            report($e);

            return $this->errorResponse(
                'Failed to send test webhook',
                Response::HTTP_INTERNAL_SERVER_ERROR
            );
        }
    }

    /**
     * Rotate webhook secret
     *
     * @group Webhook Actions
     */
    public function rotateSecret(string $id): JsonResponse
    {
        $webhook = $this->findWebhookWithOrgScope($id, 'update');

        if (! $webhook) {
            return $this->notFoundResponse('Webhook not found');
        }

        try {
            $newSecret = $this->webhookService->rotateSecret($webhook);

            return $this->successResponse(
                [
                    'secret' => $newSecret,
                    'message' => 'Webhook secret rotated successfully',
                ],
                'Webhook secret rotated successfully'
            );
        } catch (\Exception $e) {
            report($e);

            return $this->errorResponse(
                'Failed to rotate webhook secret',
                Response::HTTP_INTERNAL_SERVER_ERROR
            );
        }
    }

    /**
     * Enable a webhook
     *
     * @group Webhook Actions
     */
    public function enable(string $id): JsonResponse
    {
        $webhook = $this->findWebhookWithOrgScope($id, 'update');

        if (! $webhook) {
            return $this->notFoundResponse('Webhook not found');
        }

        if ($webhook->is_active) {
            return $this->errorResponse(
                'Webhook is already enabled',
                Response::HTTP_BAD_REQUEST
            );
        }

        try {
            $this->webhookService->enableWebhook($webhook);

            return $this->successResponse(
                ['is_active' => true],
                'Webhook enabled successfully'
            );
        } catch (\Exception $e) {
            report($e);

            return $this->errorResponse(
                'Failed to enable webhook',
                Response::HTTP_INTERNAL_SERVER_ERROR
            );
        }
    }

    /**
     * Disable a webhook
     *
     * @group Webhook Actions
     */
    public function disable(string $id): JsonResponse
    {
        $webhook = $this->findWebhookWithOrgScope($id, 'update');

        if (! $webhook) {
            return $this->notFoundResponse('Webhook not found');
        }

        if (! $webhook->is_active) {
            return $this->errorResponse(
                'Webhook is already disabled',
                Response::HTTP_BAD_REQUEST
            );
        }

        try {
            $this->webhookService->disableWebhook($webhook);

            return $this->successResponse(
                ['is_active' => false],
                'Webhook disabled successfully'
            );
        } catch (\Exception $e) {
            report($e);

            return $this->errorResponse(
                'Failed to disable webhook',
                Response::HTTP_INTERNAL_SERVER_ERROR
            );
        }
    }
}
