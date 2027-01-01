<?php

namespace App\Http\Controllers\v1;

use App\Http\Controllers\Controller;
use App\Http\Requests\v1\OwnerReservationRequest;
use App\Services\Authentication\AccountInvitations;
use App\Services\Authentication\NovaVerseTeam;
use App\Services\Authentication\OwnerReservation;
use Illuminate\Http\JsonResponse;
use Throwable;

final class OwnerReservationController extends Controller
{
    public function teamAccess(OwnerReservationRequest $request): JsonResponse
    {
        return response()->json(NovaVerseTeam::check(
            $request->getUser(), $request->validated('ticket'), $request->validated('subject'),
        ))->header('Cache-Control', 'private, no-store');
    }

    public function check(OwnerReservationRequest $request, OwnerReservation $reservation, AccountInvitations $invitations): JsonResponse
    {
        $email = $request->validated('identifier');

        return response()->json(['reserved' => $reservation->available($email) || $invitations->available($email)], 200, ['Cache-Control' => 'no-store']);
    }

    // NovaVerse may redeem a dashboard invitation before a new user has a VPN.
    // The initial owner reservation and its availability never cross this route.
    public function claimInvitation(OwnerReservationRequest $request, AccountInvitations $invitations): JsonResponse
    {
        try {
            $claimed = $invitations->claim($request->validated('identifier'), $request->validated('code'), $request->validated('password'));
        } catch (Throwable) {
            return response()->json(['claimed' => false], 503, ['Cache-Control' => 'no-store']);
        }

        return response()->json(['claimed' => $claimed], $claimed ? 200 : 422, ['Cache-Control' => 'no-store']);
    }

    public function claim(OwnerReservationRequest $request, OwnerReservation $reservation, AccountInvitations $invitations): JsonResponse
    {
        try {
            $email = $request->validated('identifier');
            $service = $reservation->available($email) ? $reservation : $invitations;
            $claimed = $service->claim($email, $request->validated('code'), $request->validated('password'));
        } catch (Throwable) {
            return response()->json(['claimed' => false], 503, ['Cache-Control' => 'no-store']);
        }

        return response()->json(['claimed' => $claimed], $claimed ? 200 : 422, ['Cache-Control' => 'no-store']);
    }
}
