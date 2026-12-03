package core

import (
	"context"

	"reverseresearch/internal/androidinspect"
	"reverseresearch/internal/fridainspect"
	"reverseresearch/internal/job"
)

func (s *Service) fridaManager() (*fridainspect.Manager, error) {
	index, err := s.ScanTools()
	if err != nil {
		return nil, err
	}
	return fridainspect.New(s.root, index)
}

func (s *Service) FridaDevices(ctx context.Context) ([]fridainspect.Device, error) {
	manager, err := s.fridaManager()
	if err != nil {
		return nil, err
	}
	return manager.Devices(ctx)
}

func (s *Service) FridaProcesses(ctx context.Context, deviceID string) ([]fridainspect.Process, error) {
	manager, err := s.fridaManager()
	if err != nil {
		return nil, err
	}
	return manager.Processes(ctx, deviceID)
}

func (s *Service) PrepareFridaWorkspace(deviceID string) (androidinspect.Workspace, error) {
	return androidinspect.PrepareWorkspace(s.root, deviceID)
}

func (s *Service) PlanFridaScript(ctx context.Context, request fridainspect.ScriptPlanRequest) (fridainspect.ScriptPlan, error) {
	manager, err := s.fridaManager()
	if err != nil {
		return fridainspect.ScriptPlan{}, err
	}
	return manager.PlanScript(ctx, s.jobs, request)
}

func (s *Service) PrepareFridaScript(ctx context.Context, jobID, operationID, deviceID string, pid uint32, processName string) (job.Job, error) {
	manager, err := s.fridaManager()
	if err != nil {
		return job.Job{}, err
	}
	return manager.PrepareScript(ctx, s.jobs, jobID, operationID, deviceID, pid, processName)
}

func (s *Service) ExecuteFridaScript(ctx context.Context, request fridainspect.ScriptExecuteRequest) (fridainspect.ScriptExecution, error) {
	manager, err := s.fridaManager()
	if err != nil {
		return fridainspect.ScriptExecution{}, err
	}
	return manager.ExecuteScript(ctx, s.jobs, request)
}

func (s *Service) FridaScriptReceipt(jobID, operationID string) (fridainspect.ScriptReceiptStatus, error) {
	return fridainspect.ReadScriptReceipt(s.root, s.jobs, jobID, operationID)
}

func (s *Service) ReconcileFridaScript(ctx context.Context, jobID, operationID string) (fridainspect.ScriptReceiptStatus, error) {
	return fridainspect.ReconcileScriptReceipt(ctx, s.root, s.jobs, jobID, operationID)
}
